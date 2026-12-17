/**
 * Billetera del teléfono (#91, ADR-003 D5, ADR-004 D1/D4).
 *
 * La llave vive SOLO en este dispositivo. En reposo se guarda envuelta con una
 * clave AES-GCM derivada del PIN de 4 dígitos (PBKDF2-SHA256, 600 000
 * iteraciones, sal aleatoria) en IndexedDB. Para firmar se desenvuelve con
 * `extractable: false`, se firma y se descarta: los bytes de la llave nunca
 * quedan en una variable de JavaScript en la ruta de firma.
 *
 * Si el navegador no soporta Ed25519 en WebCrypto, la semilla se guarda
 * cifrada con AES-GCM/PIN y se descifra solo dentro de `sign`.
 *
 * Honestidad sobre el PIN: 4 dígitos son 10 000 combinaciones. Protege contra
 * el uso casual de un celular compartido o desbloqueado; NO resiste a alguien
 * con acceso técnico al teléfono. Por eso van también la espera tras 5 PIN
 * equivocados, el límite por cobro y el aviso en cada cobro. No es "seguro
 * contra robo".
 *
 * `sign` no firma nada que no pase la lista blanca de #97: se decodifica el
 * XDR y se revisa cada operación y cada entrada de autorización, incluidos
 * los sub-invokes. Un contrato o función fuera de la lista no se firma.
 */
import {
  Address,
  Keypair,
  StrKey,
  TransactionBuilder,
  authorizeEntry,
  xdr,
  type FeeBumpTransaction,
  type Transaction,
} from '@stellar/stellar-sdk';
import type { DeviceWalletPort, UnsignedTransaction } from '../ports';
import testnetDeployments from '../../../../contracts/deployments/testnet.json';

/** Iteraciones PBKDF2-SHA256 (corrección de seguridad de #91: al menos 600 000). */
export const DEVICE_WALLET_PBKDF2_ITERATIONS = 600_000;

/**
 * Límite por cobro, definido en un solo lugar (#91). `sign` rechaza un retiro
 * mayor a este monto (en unidades del activo, p. ej. USDC). Es un límite por
 * firma, no por día.
 */
export const DEVICE_WALLET_MAX_WITHDRAWAL = 100;

/** PIN equivocados seguidos antes de la espera. */
export const DEVICE_WALLET_MAX_PIN_ATTEMPTS = 5;
/** Espera tras agotar los intentos, en milisegundos. */
export const DEVICE_WALLET_PIN_COOLDOWN_MS = 5 * 60_000;

/**
 * Forma mínima de `contracts/deployments/testnet.json` (y de la configuración
 * de red de #118 cuando exista): solo se lee el ID de `lot_passport`.
 */
export interface DeviceWalletDeployments {
  contracts?: {
    lotPassport?: string;
  };
}

/**
 * Lista blanca de #97 desde la configuración de despliegue: ningún ID va
 * escrito a mano en el código, así un redespliegue (p. ej. #429) solo cambia
 * `contracts/deployments/testnet.json` y la billetera sigue firmando
 * `register_lot`. Solo `lot_passport` con esa única función:
 * `attestation_registry` es material didáctico (AGENTS.md, regla 2) y no va
 * en la lista. El escrow de Trustless Work de cada compra y el contrato del
 * activo (USDC) se agregan por opciones cuando se conoce su ID, porque
 * cambian por compra/red.
 */
export function deviceWalletAllowlistFromDeployments(
  deployments: DeviceWalletDeployments,
): Record<string, string[]> {
  const lotPassport = deployments.contracts?.lotPassport;
  return lotPassport ? { [lotPassport]: ['register_lot'] } : {};
}

/** Lista blanca por defecto: la de `contracts/deployments/testnet.json`. */
export const DEVICE_WALLET_DEFAULT_ALLOWLIST: Record<string, string[]> =
  deviceWalletAllowlistFromDeployments(testnetDeployments);

/** Operaciones clásicas que esta billetera puede firmar. Todo lo demás se rechaza. */
const ALLOWED_CLASSIC_OPERATIONS = new Set([
  'payment',
  'pathPaymentStrictSend',
  'pathPaymentStrictReceive',
  'invokeHostFunction',
]);

/** Aviso de cobro (#91): punto para avisar a la persona o a quien ella elija. */
export interface DeviceWalletChargeEvent {
  /** Dirección pública de la cuenta que firmó. Nunca la llave. */
  address: string;
  /** Monto que sale de la cuenta en el primer activo de la firma. */
  amount: number;
  /** Montos que salen, por activo. Nunca se suman activos distintos. */
  amounts: Record<string, number>;
  /** Destino del primer retiro, si la transacción lo declara. */
  destination: string | null;
  /** Momento de la firma (ms). */
  at: number;
}

export type DeviceWalletChargeListener = (event: DeviceWalletChargeEvent) => void;

/** Registro guardado en el dispositivo. Solo contiene la llave envuelta/cifrada. */
export interface DeviceWalletRecord {
  version: 1;
  address: string;
  /** 'wrapped': llave Ed25519 envuelta con wrapKey. 'encrypted': semilla cifrada (sin Ed25519). */
  mode: 'wrapped' | 'encrypted';
  salt: string;
  iv: string;
  /** Llave envuelta o semilla cifrada, en base64. Nunca la llave en claro. */
  wrappedKey: string;
  iterations: number;
  failedAttempts: number;
  lockedUntil: number;
}

/** Almacenamiento del registro. Por defecto IndexedDB; en pruebas, memoria. */
export interface DeviceWalletStorage {
  get(): Promise<DeviceWalletRecord | null>;
  set(record: DeviceWalletRecord): Promise<void>;
  delete(): Promise<void>;
}

export interface DeviceWalletOptions {
  storage?: DeviceWalletStorage;
  /** Contratos/funciones permitidos (#97). Reemplaza la lista por defecto. */
  allowlist?: Record<string, string[]>;
  /**
   * Configuración de despliegue/red (#118) de donde sale la lista blanca si
   * no se pasa `allowlist`. Por defecto, `contracts/deployments/testnet.json`.
   */
  deployments?: DeviceWalletDeployments;
  /** Límite por cobro en unidades del activo. Por defecto DEVICE_WALLET_MAX_WITHDRAWAL. */
  maxWithdrawal?: number;
  /** Aviso en cada cobro. El envío real (p. ej. WhatsApp) no es parte de #91. */
  onCharge?: DeviceWalletChargeListener;
  /** Reloj inyectable para pruebas de la espera por PIN. */
  now?: () => number;
  /** Fuerza la ruta sin Ed25519 en WebCrypto (pruebas y navegadores sin soporte). */
  forceEncryptedSeed?: boolean;
}

const DB_NAME = 'yucu-device-wallet';
const STORE_NAME = 'accounts';
const RECORD_KEY = 'device';

/** IndexedDB: solo el registro con la llave envuelta. Sin respaldo en localStorage. */
export class IndexedDbDeviceWalletStorage implements DeviceWalletStorage {
  private open(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      if (typeof indexedDB === 'undefined') {
        reject(new Error('Este teléfono no permite guardar la cuenta de forma segura.'));
        return;
      }
      const request = indexedDB.open(DB_NAME, 1);
      request.onupgradeneeded = () => {
        if (!request.result.objectStoreNames.contains(STORE_NAME)) {
          request.result.createObjectStore(STORE_NAME);
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  async get(): Promise<DeviceWalletRecord | null> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const request = db.transaction(STORE_NAME, 'readonly').objectStore(STORE_NAME).get(RECORD_KEY);
      request.onsuccess = () => resolve((request.result as DeviceWalletRecord | undefined) ?? null);
      request.onerror = () => reject(request.error);
    });
  }

  async set(record: DeviceWalletRecord): Promise<void> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).put(record, RECORD_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async delete(): Promise<void> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).delete(RECORD_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }
}

/** Almacenamiento en memoria para pruebas. No guarda nada fuera del proceso. */
export class MemoryDeviceWalletStorage implements DeviceWalletStorage {
  private record: DeviceWalletRecord | null = null;
  async get(): Promise<DeviceWalletRecord | null> {
    return this.record ? { ...this.record } : null;
  }
  async set(record: DeviceWalletRecord): Promise<void> {
    this.record = { ...record };
  }
  async delete(): Promise<void> {
    this.record = null;
  }
}

function subtle(): SubtleCrypto {
  const api = globalThis.crypto?.subtle;
  if (!api) throw new Error('Este teléfono no permite firmar de forma segura.');
  return api;
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function assertPin(pin: string): void {
  if (!/^\d{4}$/.test(pin)) {
    throw new Error('El PIN debe tener 4 números.');
  }
}

/** Deriva la clave AES-GCM que envuelve la llave, desde el PIN. */
async function deriveWrapKey(pin: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const material = await subtle().importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, [
    'deriveKey',
  ]);
  return subtle().deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: salt as BufferSource, iterations },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt'],
  );
}

/** Envuelve la semilla Ed25519 en PKCS#8 para poder usar wrapKey/unwrapKey. */
function seedToPkcs8(seed: Uint8Array): Uint8Array {
  const prefix = new Uint8Array([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
  ]);
  const out = new Uint8Array(prefix.length + seed.length);
  out.set(prefix);
  out.set(seed, prefix.length);
  return out;
}

interface Outflow {
  amount: number;
  /** Activo del retiro: 'XLM', 'CÓDIGO:emisor' o el ID del contrato del token. */
  asset: string;
  destination: string | null;
}

export class DeviceWallet implements DeviceWalletPort {
  readonly kind = 'device' as const;
  private readonly storage: DeviceWalletStorage;
  private readonly allowlist: Record<string, string[]>;
  private readonly maxWithdrawal: number;
  private readonly now: () => number;
  private readonly forceEncryptedSeed: boolean;
  private readonly listeners = new Set<DeviceWalletChargeListener>();
  /**
   * Cola que serializa crear/restaurar/firmar en esta instancia: dos firmas
   * a la vez no pueden pisarse el conteo de PIN equivocados.
   */
  private queue: Promise<unknown> = Promise.resolve();

  constructor(options: DeviceWalletOptions = {}) {
    this.storage = options.storage ?? new IndexedDbDeviceWalletStorage();
    this.allowlist =
      options.allowlist ??
      (options.deployments
        ? deviceWalletAllowlistFromDeployments(options.deployments)
        : DEVICE_WALLET_DEFAULT_ALLOWLIST);
    this.maxWithdrawal = options.maxWithdrawal ?? DEVICE_WALLET_MAX_WITHDRAWAL;
    this.now = options.now ?? (() => Date.now());
    this.forceEncryptedSeed = options.forceEncryptedSeed ?? false;
    if (options.onCharge) this.listeners.add(options.onCharge);
  }

  /** Registra el aviso de cobro. Devuelve cómo quitarlo. */
  onCharge(listener: DeviceWalletChargeListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  async hasAccount(): Promise<boolean> {
    return (await this.storage.get()) !== null;
  }

  async getAddress(): Promise<string | null> {
    return (await this.storage.get())?.address ?? null;
  }

  /** Ejecuta una operación a la vez, en orden de llegada. */
  private enqueue<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.queue.then(operation, operation);
    this.queue = result.catch(() => undefined);
    return result;
  }

  createAccount(pin: string): Promise<{ address: string; recoveryCard: string }> {
    return this.enqueue(() => this.createAccountLocked(pin));
  }

  private async createAccountLocked(
    pin: string,
  ): Promise<{ address: string; recoveryCard: string }> {
    assertPin(pin);
    if (await this.hasAccount()) {
      throw new Error('Ya hay una cuenta en este teléfono.');
    }
    const keypair = Keypair.random();
    await this.storeKeypair(keypair, pin);
    return { address: keypair.publicKey(), recoveryCard: recoveryCardText(keypair.secret()) };
  }

  restoreAccount(
    recoveryCard: string,
    newPin: string,
    options?: { replace?: boolean },
  ): Promise<{ address: string }> {
    return this.enqueue(() => this.restoreAccountLocked(recoveryCard, newPin, options));
  }

  private async restoreAccountLocked(
    recoveryCard: string,
    newPin: string,
    options?: { replace?: boolean },
  ): Promise<{ address: string }> {
    assertPin(newPin);
    const secret = parseRecoveryCard(recoveryCard);
    if (!secret) {
      // Tarjeta equivocada: no se crea ninguna cuenta.
      throw new Error('Esa tarjeta no es válida. Revisa el texto e inténtalo otra vez.');
    }
    // Nunca sobrescribir en silencio: la cuenta que ya está en el teléfono
    // puede no tener tarjeta de recuperación y se perdería para siempre.
    // Reemplazarla exige pedirlo de forma explícita.
    if (!options?.replace && (await this.hasAccount())) {
      throw new Error(
        'Ya hay una cuenta en este teléfono. No se reemplazó: si esa cuenta no tiene tarjeta de recuperación, se perdería.',
      );
    }
    const keypair = Keypair.fromSecret(secret);
    await this.storeKeypair(keypair, newPin);
    return { address: keypair.publicKey() };
  }

  /**
   * Firma si la transacción pasa la lista blanca (#97) y el límite por cobro.
   * El PIN incorrecto no firma y cuenta para la espera.
   */
  sign(tx: UnsignedTransaction, pin: string): Promise<string> {
    return this.enqueue(() => this.signLocked(tx, pin));
  }

  private async signLocked(tx: UnsignedTransaction, pin: string): Promise<string> {
    assertPin(pin);
    const record = await this.storage.get();
    if (!record) throw new Error('Todavía no hay una cuenta en este teléfono.');
    if (record.lockedUntil > this.now()) {
      const minutes = Math.max(1, Math.ceil((record.lockedUntil - this.now()) / 60_000));
      throw new Error(`Demasiados PIN equivocados. Espera ${minutes} minuto(s) e inténtalo otra vez.`);
    }

    const parsed = TransactionBuilder.fromXDR(tx.xdr, tx.networkPassphrase);
    const inner: Transaction =
      'innerTransaction' in parsed ? (parsed as FeeBumpTransaction).innerTransaction : (parsed as Transaction);

    // Lista blanca y límite ANTES de pedir la llave: nada fuera de la lista se firma.
    const outflows = this.inspect(inner, record.address);
    // El límite es por activo: nunca se suman montos de activos distintos
    // (p. ej. XLM y USDC) como si fueran el mismo dinero.
    const amounts: Record<string, number> = {};
    for (const outflow of outflows) {
      amounts[outflow.asset] = (amounts[outflow.asset] ?? 0) + outflow.amount;
    }
    if (Object.values(amounts).some((amount) => amount > this.maxWithdrawal)) {
      throw new Error(
        `Este cobro supera el límite por firma (${this.maxWithdrawal} por activo). No se firmó nada.`,
      );
    }

    const signBytes = await this.unlockSigner(record, pin);
    try {
      await this.signTransaction(inner, record.address, signBytes);
    } finally {
      // La CryptoKey desenvuelta se descarta al salir; no queda guardada.
    }

    if (outflows.length > 0) {
      const event: DeviceWalletChargeEvent = {
        address: record.address,
        amount: amounts[outflows[0].asset] ?? 0,
        amounts,
        destination: outflows[0]?.destination ?? null,
        at: this.now(),
      };
      for (const listener of this.listeners) {
        try {
          listener(event);
        } catch {
          // El aviso nunca debe tumbar una firma ya hecha.
        }
      }
    }
    return parsed.toXDR();
  }

  /** Guarda la llave envuelta (o cifrada, sin Ed25519) y nada más. */
  private async storeKeypair(keypair: Keypair, pin: string): Promise<void> {
    const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const wrapKey = await deriveWrapKey(pin, salt, DEVICE_WALLET_PBKDF2_ITERATIONS);
    const seed = new Uint8Array(keypair.rawSecretKey());

    let mode: DeviceWalletRecord['mode'] = 'wrapped';
    let wrapped: ArrayBuffer;
    if (this.forceEncryptedSeed) {
      mode = 'encrypted';
      wrapped = await subtle().encrypt({ name: 'AES-GCM', iv: iv as BufferSource }, wrapKey, seed as BufferSource);
    } else {
      try {
        const edKey = await subtle().importKey(
          'pkcs8',
          seedToPkcs8(seed) as BufferSource,
          { name: 'Ed25519' },
          true, // solo para envolverla ahora; al firmar se desenvuelve no exportable
          ['sign'],
        );
        wrapped = await subtle().wrapKey('pkcs8', edKey, wrapKey, {
          name: 'AES-GCM',
          iv: iv as BufferSource,
        });
      } catch {
        // Navegador sin Ed25519 en WebCrypto: cifrado con PIN, descifra solo en sign.
        mode = 'encrypted';
        wrapped = await subtle().encrypt(
          { name: 'AES-GCM', iv: iv as BufferSource },
          wrapKey,
          seed as BufferSource,
        );
      }
    }
    seed.fill(0);

    await this.storage.set({
      version: 1,
      address: keypair.publicKey(),
      mode,
      salt: toBase64(salt),
      iv: toBase64(iv),
      wrappedKey: toBase64(new Uint8Array(wrapped)),
      iterations: DEVICE_WALLET_PBKDF2_ITERATIONS,
      failedAttempts: 0,
      lockedUntil: 0,
    });
  }

  /**
   * Desenvuelve la llave con el PIN y devuelve una función de firma.
   * En la ruta 'wrapped' la llave es una CryptoKey no exportable: sus bytes
   * nunca aparecen en JavaScript. En la ruta 'encrypted' la semilla se
   * descifra solo aquí dentro y se borra tras firmar.
   */
  private async unlockSigner(
    record: DeviceWalletRecord,
    pin: string,
  ): Promise<(payload: Uint8Array) => Promise<Uint8Array>> {
    let signBytes: (payload: Uint8Array) => Promise<Uint8Array>;
    try {
      const wrapKey = await deriveWrapKey(pin, fromBase64(record.salt), record.iterations);
      const iv = fromBase64(record.iv);
      if (record.mode === 'wrapped') {
        const edKey = await subtle().unwrapKey(
          'pkcs8',
          fromBase64(record.wrappedKey) as BufferSource,
          wrapKey,
          { name: 'AES-GCM', iv: iv as BufferSource },
          { name: 'Ed25519' },
          false, // no exportable: exportKey debe fallar
          ['sign'],
        );
        signBytes = async (payload) =>
          new Uint8Array(await subtle().sign('Ed25519', edKey, payload as BufferSource));
      } else {
        const seed = new Uint8Array(
          await subtle().decrypt(
            { name: 'AES-GCM', iv: iv as BufferSource },
            wrapKey,
            fromBase64(record.wrappedKey) as BufferSource,
          ),
        );
        const keypair = Keypair.fromRawEd25519Seed(seed);
        seed.fill(0);
        signBytes = async (payload) => new Uint8Array(keypair.sign(payload));
      }
    } catch (error) {
      // Solo un fallo de autenticación AES-GCM (OperationError) cuenta como
      // PIN equivocado; con AES-GCM eso incluye un registro dañado, que no
      // se puede distinguir de un PIN incorrecto. Cualquier otro error (un
      // registro ilegible, un navegador sin soporte) no es culpa del PIN y
      // no debe acercar la espera a quien escribió bien su PIN.
      if (error instanceof Error && error.name === 'OperationError') {
        await this.registerFailedAttempt();
        throw new Error('PIN incorrecto. No se firmó nada.');
      }
      throw new Error('No se pudo abrir la cuenta en este teléfono. No se firmó nada.');
    }
    await this.resetAttempts();
    return signBytes;
  }

  private async resetAttempts(): Promise<void> {
    // Se relee el registro: nunca se escribe sobre una copia vieja.
    const record = await this.storage.get();
    if (record && (record.failedAttempts !== 0 || record.lockedUntil !== 0)) {
      await this.storage.set({ ...record, failedAttempts: 0, lockedUntil: 0 });
    }
  }

  private async registerFailedAttempt(): Promise<void> {
    // Se relee el registro antes de sumar: un intento fallido no se pierde
    // aunque otra firma haya escrito entre la lectura inicial y esta.
    const record = await this.storage.get();
    if (!record) return;
    const failedAttempts = record.failedAttempts + 1;
    const lockedUntil =
      failedAttempts >= DEVICE_WALLET_MAX_PIN_ATTEMPTS
        ? this.now() + DEVICE_WALLET_PIN_COOLDOWN_MS
        : record.lockedUntil;
    await this.storage.set({ ...record, failedAttempts, lockedUntil });
  }

  /** Firma el sobre si la cuenta es fuente, y sus entradas de autorización Soroban. */
  private async signTransaction(
    tx: Transaction,
    address: string,
    signBytes: (payload: Uint8Array) => Promise<Uint8Array>,
  ): Promise<void> {
    for (const op of tx.operations) {
      if (op.type !== 'invokeHostFunction' || !op.auth) continue;
      for (let i = 0; i < op.auth.length; i++) {
        const entry = op.auth[i] as unknown as AuthEntryShape;
        if (entry.credentials.type !== 'sorobanCredentialsAddress') continue;
        const credentials = entry.credentials.address;
        if (!credentials || scAddressToString(credentials.address) !== address) continue;
        const validUntil = Number(credentials.signatureExpirationLedger);
        if (!validUntil) {
          throw new Error('La transacción no dice hasta cuándo vale la autorización. No se firmó nada.');
        }
        op.auth[i] = await authorizeEntry(
          op.auth[i],
          async (_preimage: unknown, payload: Uint8Array) => signBytes(payload),
          validUntil,
          tx.networkPassphrase,
          address,
        );
      }
    }

    const needsEnvelope =
      tx.source === address || tx.operations.some((op) => op.source === address);
    if (needsEnvelope) {
      const signature = await signBytes(new Uint8Array(tx.hash()));
      const hint = new Uint8Array(StrKey.decodeEd25519PublicKey(address)).subarray(-4);
      tx.signatures.push(
        new xdr.DecoratedSignature({
          hint,
          signature,
        }),
      );
    }
  }

  /**
   * Lista blanca de #97: revisa operaciones y todo el árbol de autorización.
   * Devuelve los retiros desde esta cuenta (para el límite y el aviso).
   */
  private inspect(tx: Transaction, address: string): Outflow[] {
    const outflows: Outflow[] = [];
    for (const op of tx.operations) {
      if (!ALLOWED_CLASSIC_OPERATIONS.has(op.type)) {
        throw new Error('Esta operación no es de Yucu. No se firmó.');
      }
      const source = op.source ?? tx.source;
      if (op.type === 'payment' && source === address) {
        outflows.push({
          amount: Number(op.amount),
          asset: assetKey(op.asset),
          destination: op.destination,
        });
      }
      if (
        (op.type === 'pathPaymentStrictSend' || op.type === 'pathPaymentStrictReceive') &&
        source === address
      ) {
        const amount = op.type === 'pathPaymentStrictSend' ? op.sendAmount : op.destAmount;
        const asset = op.type === 'pathPaymentStrictSend' ? op.sendAsset : op.destAsset;
        outflows.push({ amount: Number(amount), asset: assetKey(asset), destination: op.destination });
      }
      if (op.type === 'invokeHostFunction') {
        const func = op.func as unknown as HostFunctionShape;
        if (func.type !== 'hostFunctionTypeInvokeContract' || !func.invokeContract) {
          throw new Error('Esta operación no es de Yucu. No se firmó.');
        }
        this.inspectContractCall(func.invokeContract, address, outflows);
        for (const entry of op.auth ?? []) {
          this.inspectInvocation(
            (entry as unknown as AuthEntryShape).rootInvocation,
            address,
            outflows,
          );
        }
      }
    }
    return outflows;
  }

  private inspectInvocation(
    invocation: InvocationShape,
    address: string,
    outflows: Outflow[],
  ): void {
    const fn = invocation.function;
    if (fn.type !== 'sorobanAuthorizedFunctionTypeContractFn' || !fn.contractFn) {
      // createContract y demás funciones de autorización no están en la lista.
      throw new Error('Esta operación no es de Yucu. No se firmó.');
    }
    this.inspectContractCall(fn.contractFn, address, outflows);
    for (const sub of invocation.subInvocations ?? []) {
      this.inspectInvocation(sub, address, outflows);
    }
  }

  private inspectContractCall(
    call: ContractCallShape,
    address: string,
    outflows: Outflow[],
  ): void {
    const contractId = scAddressToString(call.contractAddress);
    const functionName = call.functionName.toString();
    const allowedFunctions = contractId ? this.allowlist[contractId] : undefined;
    if (!allowedFunctions || (allowedFunctions.length > 0 && !allowedFunctions.includes(functionName))) {
      throw new Error('Esta operación no es de Yucu. No se firmó.');
    }
    // Un transfer escondido en un sub-invoke también cuenta como retiro.
    if (functionName === 'transfer') {
      const args = call.args ?? [];
      const from = args[0] ? scValAddressToString(args[0]) : null;
      if (from === address) {
        outflows.push({
          amount: args[2] ? scValToAmount(args[2]) : Number.POSITIVE_INFINITY,
          // El activo de un transfer Soroban es su contrato: límite por contrato.
          asset: contractId ?? 'desconocido',
          destination: args[1] ? scValAddressToString(args[1]) : null,
        });
      }
    }
  }
}

// Formas estructurales del XDR de @stellar/stellar-sdk v17 (objetos, no métodos).
interface ContractCallShape {
  contractAddress: unknown;
  functionName: { toString(): string };
  args?: ScValShape[];
}
interface HostFunctionShape {
  type: string;
  invokeContract?: ContractCallShape;
}
interface InvocationShape {
  function: { type: string; contractFn?: ContractCallShape };
  subInvocations?: InvocationShape[];
}
interface AuthEntryShape {
  credentials: {
    type: string;
    address?: { address: unknown; signatureExpirationLedger: number | bigint };
  };
  rootInvocation: InvocationShape;
}
interface ScValShape {
  type: string;
  address?: unknown;
  i128?: { hi: bigint; lo: bigint };
  u64?: bigint;
  i64?: bigint;
}

/** Clave de activo para el límite por activo: 'XLM' o 'CÓDIGO:emisor'. */
function assetKey(asset: {
  isNative(): boolean;
  getCode(): string;
  getIssuer(): string | undefined;
}): string {
  return asset.isNative() ? 'XLM' : `${asset.getCode()}:${asset.getIssuer()}`;
}

function scAddressToString(value: unknown): string | null {
  try {
    return Address.fromScAddress(value as Parameters<typeof Address.fromScAddress>[0]).toString();
  } catch {
    return null;
  }
}

function scValAddressToString(value: ScValShape): string | null {
  return value.type === 'scvAddress' ? scAddressToString(value.address) : null;
}

/** Monto i128 de un transfer, en unidades del activo (7 decimales en Stellar). */
function scValToAmount(value: ScValShape): number {
  if (value.type === 'scvI128' && value.i128) {
    return Number((value.i128.hi << 64n) | value.i128.lo) / 10_000_000;
  }
  if (value.type === 'scvU64' && value.u64 !== undefined) {
    return Number(value.u64) / 10_000_000;
  }
  if (value.type === 'scvI64' && value.i64 !== undefined) {
    return Number(value.i64) / 10_000_000;
  }
  return Number.POSITIVE_INFINITY;
}

/** Texto de la tarjeta de recuperación en papel. Nunca se envía al servidor. */
export function recoveryCardText(secret: string): string {
  const grouped = secret.match(/.{1,4}/g)?.join(' ') ?? secret;
  return [
    'TARJETA DE RECUPERACIÓN YUCU',
    'Guárdala en un lugar seguro. Quien la tenga puede recuperar tu cuenta.',
    grouped,
  ].join('\n');
}

/** Lee la llave secreta de la tarjeta. Devuelve null si no es válida. */
export function parseRecoveryCard(card: string): string | null {
  const candidates: string[] = [];
  for (const line of card.split(/\r?\n/)) {
    candidates.push(line.replace(/[^A-Za-z2-7]/g, '').toUpperCase());
  }
  candidates.push(card.replace(/[^A-Za-z2-7]/g, '').toUpperCase());
  for (const candidate of candidates) {
    for (const match of candidate.matchAll(/S[A-Z2-7]{55}/g)) {
      if (StrKey.isValidEd25519SecretSeed(match[0])) return match[0];
    }
  }
  return null;
}
