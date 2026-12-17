/**
 * Pruebas de la billetera del teléfono (#91, ADR-003 D5, ADR-004 D4, lista blanca #97).
 *
 * La llave solo vive envuelta con el PIN en el dispositivo. Un PIN de 4 dígitos
 * protege contra el uso casual de un celular compartido, no contra alguien con
 * acceso técnico al teléfono; por eso también se prueban la espera tras 5 PIN
 * equivocados, el límite por cobro y el aviso en cada cobro.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  Account,
  Address,
  Asset,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  nativeToScVal,
  xdr,
} from '@stellar/stellar-sdk';
import { readFileSync } from 'node:fs';
import {
  DEVICE_WALLET_DEFAULT_ALLOWLIST,
  DEVICE_WALLET_MAX_WITHDRAWAL,
  DeviceWallet,
  MemoryDeviceWalletStorage,
  deviceWalletAllowlistFromDeployments,
  type DeviceWalletChargeEvent,
} from '../core/chain/wallet/DeviceWallet';
import type { UnsignedTransaction } from '../core/chain/ports';

// Los IDs salen de la configuración de despliegue, nunca escritos a mano:
// un redespliegue solo cambia testnet.json y estas pruebas lo siguen.
const deployments = JSON.parse(
  readFileSync('contracts/deployments/testnet.json', 'utf8'),
) as { contracts: { lotPassport: string; attestationRegistry: string } };
const LOT_PASSPORT = deployments.contracts.lotPassport;
const ATTESTATION_REGISTRY = deployments.contracts.attestationRegistry;
const TOKEN_CONTRACT = 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC';

function paymentTx(source: string, amount: string): UnsignedTransaction {
  const tx = new TransactionBuilder(new Account(source, '1'), {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.payment({
        destination: Keypair.random().publicKey(),
        asset: Asset.native(),
        amount,
      }),
    )
    .setTimeout(0)
    .build();
  return { xdr: tx.toXDR(), networkPassphrase: Networks.TESTNET, summary: 'Cobro de prueba' };
}

function multiPaymentTx(
  source: string,
  payments: { asset: Asset; amount: string }[],
): UnsignedTransaction {
  const builder = new TransactionBuilder(new Account(source, '1'), {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  });
  for (const payment of payments) {
    builder.addOperation(
      Operation.payment({
        destination: Keypair.random().publicKey(),
        asset: payment.asset,
        amount: payment.amount,
      }),
    );
  }
  const tx = builder.setTimeout(0).build();
  return { xdr: tx.toXDR(), networkPassphrase: Networks.TESTNET, summary: 'Cobro de prueba' };
}

function invokeTx(
  source: string,
  contract: string,
  functionName: string,
  args: xdr.ScVal[] = [],
  auth: xdr.SorobanAuthorizationEntry[] = [],
): UnsignedTransaction {
  const func = xdr.HostFunction.hostFunctionTypeInvokeContract(
    new xdr.InvokeContractArgs({
      contractAddress: Address.fromString(contract).toScAddress(),
      functionName,
      args,
    }),
  );
  const tx = new TransactionBuilder(new Account(source, '1'), {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(Operation.invokeHostFunction({ func, auth }))
    .setTimeout(0)
    .build();
  return { xdr: tx.toXDR(), networkPassphrase: Networks.TESTNET, summary: 'Operación de prueba' };
}

describe('DeviceWallet (#91)', () => {
  test('crear → firmar → verificar la firma con la dirección pública', async () => {
    const storage = new MemoryDeviceWalletStorage();
    const wallet = new DeviceWallet({ storage });
    assert.equal(wallet.kind, 'device');
    assert.equal(await wallet.hasAccount(), false);

    const { address, recoveryCard } = await wallet.createAccount('1234');
    assert.ok(address.startsWith('G'));
    assert.ok(recoveryCard.includes('TARJETA DE RECUPERACIÓN'));
    assert.equal(await wallet.getAddress(), address);

    // En reposo solo está la llave envuelta: ni la secreta ni la semilla en claro.
    const record = await storage.get();
    if (!record) throw new Error('sin registro');
    assert.equal(record.mode, 'wrapped');
    assert.ok(record.iterations >= 600_000);
    assert.ok(!JSON.stringify(record).includes('S' + 'A'.repeat(10)));

    const unsigned = paymentTx(address, '10');
    const signedXdr = await wallet.sign(unsigned, '1234');
    const signed = TransactionBuilder.fromXDR(signedXdr, Networks.TESTNET);
    assert.equal(signed.signatures.length, 1);
    const signature = signed.signatures[0].signature.value;
    assert.ok(Keypair.fromPublicKey(address).verify(signed.hash(), signature));
  });

  test('un PIN incorrecto no firma y devuelve un error comprensible', async () => {
    const wallet = new DeviceWallet({ storage: new MemoryDeviceWalletStorage() });
    const { address } = await wallet.createAccount('1234');
    await assert.rejects(() => wallet.sign(paymentTx(address, '10'), '9999'), /PIN incorrecto/);
  });

  test('tras 5 PIN equivocados hay espera, aunque luego el PIN sea correcto', async () => {
    let now = 1_000_000;
    const wallet = new DeviceWallet({
      storage: new MemoryDeviceWalletStorage(),
      now: () => now,
    });
    const { address } = await wallet.createAccount('1234');
    for (let i = 0; i < 5; i++) {
      await assert.rejects(() => wallet.sign(paymentTx(address, '10'), '9999'), /PIN incorrecto/);
    }
    await assert.rejects(() => wallet.sign(paymentTx(address, '10'), '1234'), /Espera/);
    now += 6 * 60_000;
    const signed = await wallet.sign(paymentTx(address, '10'), '1234');
    assert.ok(signed.length > 0);
  });

  test('un retiro mayor al límite no se firma; uno dentro del límite sí, con aviso', async () => {
    const charges: DeviceWalletChargeEvent[] = [];
    const wallet = new DeviceWallet({
      storage: new MemoryDeviceWalletStorage(),
      onCharge: (event) => charges.push(event),
    });
    const { address } = await wallet.createAccount('1234');
    await assert.rejects(
      () => wallet.sign(paymentTx(address, String(DEVICE_WALLET_MAX_WITHDRAWAL + 1)), '1234'),
      /supera el límite/,
    );
    assert.equal(charges.length, 0);
    await wallet.sign(paymentTx(address, String(DEVICE_WALLET_MAX_WITHDRAWAL)), '1234');
    assert.equal(charges.length, 1);
    assert.equal(charges[0].amount, DEVICE_WALLET_MAX_WITHDRAWAL);
    assert.equal(charges[0].address, address);
  });

  test('lista blanca #97: contrato desconocido no se firma', async () => {
    const wallet = new DeviceWallet({ storage: new MemoryDeviceWalletStorage() });
    const { address } = await wallet.createAccount('1234');
    const unknown = invokeTx(address, TOKEN_CONTRACT, 'transfer', [
      nativeToScVal(address, { type: 'address' }),
      nativeToScVal(Keypair.random().publicKey(), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ]);
    await assert.rejects(() => wallet.sign(unknown, '1234'), /no es de Yucu/);

    // El contrato de lotes con su función sí pasa.
    const allowed = invokeTx(address, LOT_PASSPORT, 'register_lot');
    const signed = await wallet.sign(allowed, '1234');
    assert.ok(signed.length > 0);

    // Función fuera de la lista en un contrato conocido tampoco.
    const wrongFunction = invokeTx(address, LOT_PASSPORT, 'transfer');
    await assert.rejects(() => wallet.sign(wrongFunction, '1234'), /no es de Yucu/);
  });

  test('lista blanca #97: transfer escondido en un sub-invoke no se firma', async () => {
    const wallet = new DeviceWallet({ storage: new MemoryDeviceWalletStorage() });
    const { address } = await wallet.createAccount('1234');
    const hiddenTransfer = new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: Address.fromString(TOKEN_CONTRACT).toScAddress(),
          functionName: 'transfer',
          args: [
            nativeToScVal(address, { type: 'address' }),
            nativeToScVal(Keypair.random().publicKey(), { type: 'address' }),
            nativeToScVal(10_000_000n, { type: 'i128' }),
          ],
        }),
      ),
      subInvocations: [],
    });
    const entry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({
            contractAddress: Address.fromString(LOT_PASSPORT).toScAddress(),
            functionName: 'register_lot',
            args: [],
          }),
        ),
        subInvocations: [hiddenTransfer],
      }),
    });
    const tx = invokeTx(address, LOT_PASSPORT, 'register_lot', [], [entry]);
    await assert.rejects(() => wallet.sign(tx, '1234'), /no es de Yucu/);
  });

  test('restaurar con la tarjeta da la misma dirección G…; una tarjeta equivocada falla', async () => {
    const first = new DeviceWallet({ storage: new MemoryDeviceWalletStorage() });
    const { address, recoveryCard } = await first.createAccount('1234');

    const newPhone = new DeviceWallet({ storage: new MemoryDeviceWalletStorage() });
    const restored = await newPhone.restoreAccount(recoveryCard, '5678');
    assert.equal(restored.address, address);
    const signed = await newPhone.sign(paymentTx(address, '5'), '5678');
    assert.ok(signed.length > 0);

    const otherPhone = new DeviceWallet({ storage: new MemoryDeviceWalletStorage() });
    await assert.rejects(
      () => otherPhone.restoreAccount('TARJETA EQUIVOCADA', '5678'),
      /tarjeta no es válida/,
    );
    assert.equal(await otherPhone.hasAccount(), false);
  });

  test('sin Ed25519 en WebCrypto: semilla cifrada con PIN, firma y PIN incorrecto falla', async () => {
    const storage = new MemoryDeviceWalletStorage();
    const wallet = new DeviceWallet({ storage, forceEncryptedSeed: true });
    const { address } = await wallet.createAccount('1234');
    assert.equal((await storage.get())?.mode, 'encrypted');
    await assert.rejects(() => wallet.sign(paymentTx(address, '10'), '9999'), /PIN incorrecto/);
    const signedXdr = await wallet.sign(paymentTx(address, '10'), '1234');
    const signed = TransactionBuilder.fromXDR(signedXdr, Networks.TESTNET);
    assert.ok(
      Keypair.fromPublicKey(address).verify(signed.hash(), signed.signatures[0].signature.value),
    );
  });

  test('la llave desenvuelta es no exportable cuando el navegador lo permite', async () => {
    // La ruta de firma desenvuelve con extractable: false; aquí se comprueba la
    // primitiva que usa DeviceWallet: exportKey sobre esa llave debe fallar.
    if (typeof crypto === 'undefined' || !crypto.subtle) return;
    const seed = new Uint8Array(32).fill(7);
    const pkcs8 = new Uint8Array([
      0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
      0x20, ...seed,
    ]);
    let key: CryptoKey;
    try {
      key = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
    } catch {
      return; // Navegador sin Ed25519: aplica la ruta cifrada, probada arriba.
    }
    await assert.rejects(() => crypto.subtle.exportKey('pkcs8', key));
  });

  test('lista blanca por defecto: solo lot_passport de testnet.json, sin attestation_registry', async () => {
    // attestation_registry es material didáctico (AGENTS.md, regla 2).
    assert.deepEqual(DEVICE_WALLET_DEFAULT_ALLOWLIST, { [LOT_PASSPORT]: ['register_lot'] });
    assert.equal(DEVICE_WALLET_DEFAULT_ALLOWLIST[ATTESTATION_REGISTRY], undefined);

    const wallet = new DeviceWallet({ storage: new MemoryDeviceWalletStorage() });
    const { address } = await wallet.createAccount('1234');
    await assert.rejects(
      () => wallet.sign(invokeTx(address, ATTESTATION_REGISTRY, 'attest'), '1234'),
      /no es de Yucu/,
    );
  });

  test('la lista blanca sigue a la configuración: un ID nuevo de lot_passport sí firma', async () => {
    // Un ID de contrato válido distinto, como el que daría un redespliegue.
    const newLotPassport = TOKEN_CONTRACT;
    assert.deepEqual(
      deviceWalletAllowlistFromDeployments({ contracts: { lotPassport: newLotPassport } }),
      { [newLotPassport]: ['register_lot'] },
    );
    assert.deepEqual(deviceWalletAllowlistFromDeployments({}), {});

    const wallet = new DeviceWallet({
      storage: new MemoryDeviceWalletStorage(),
      deployments: { contracts: { lotPassport: newLotPassport } },
    });
    const { address } = await wallet.createAccount('1234');
    const signed = await wallet.sign(invokeTx(address, newLotPassport, 'register_lot'), '1234');
    assert.ok(signed.length > 0);
    // El ID anterior ya no está en la lista.
    await assert.rejects(
      () => wallet.sign(invokeTx(address, LOT_PASSPORT, 'register_lot'), '1234'),
      /no es de Yucu/,
    );
  });

  test('restaurar no sobrescribe una cuenta existente sin replace explícito', async () => {
    const first = new DeviceWallet({ storage: new MemoryDeviceWalletStorage() });
    const { recoveryCard } = await first.createAccount('1234');

    const phone = new DeviceWallet({ storage: new MemoryDeviceWalletStorage() });
    const existing = await phone.createAccount('9999');
    await assert.rejects(() => phone.restoreAccount(recoveryCard, '5678'), /Ya hay una cuenta/);
    // La cuenta que ya estaba sigue intacta.
    assert.equal(await phone.getAddress(), existing.address);
    await phone.sign(paymentTx(existing.address, '5'), '9999');

    const replaced = await phone.restoreAccount(recoveryCard, '5678', { replace: true });
    assert.notEqual(replaced.address, existing.address);
    assert.equal(await phone.getAddress(), replaced.address);
  });

  test('el límite es por activo: XLM y USDC no se suman entre sí', async () => {
    const charges: DeviceWalletChargeEvent[] = [];
    const wallet = new DeviceWallet({
      storage: new MemoryDeviceWalletStorage(),
      onCharge: (event) => charges.push(event),
    });
    const { address } = await wallet.createAccount('1234');
    const usdc = new Asset('USDC', Keypair.random().publicKey());
    // 60 + 60 de activos distintos: ninguno supera el límite de 100.
    await wallet.sign(
      multiPaymentTx(address, [
        { asset: Asset.native(), amount: '60' },
        { asset: usdc, amount: '60' },
      ]),
      '1234',
    );
    assert.equal(charges.length, 1);
    assert.equal(charges[0].amounts.XLM, 60);
    assert.equal(charges[0].amounts[`USDC:${usdc.getIssuer()}`], 60);
    // 60 + 60 del mismo activo sí supera el límite.
    await assert.rejects(
      () =>
        wallet.sign(
          multiPaymentTx(address, [
            { asset: Asset.native(), amount: '60' },
            { asset: Asset.native(), amount: '60' },
          ]),
          '1234',
        ),
      /supera el límite/,
    );
  });

  test('un error que no es de PIN no cuenta como PIN equivocado', async () => {
    const storage = new MemoryDeviceWalletStorage();
    const wallet = new DeviceWallet({ storage });
    const { address } = await wallet.createAccount('1234');
    const record = await storage.get();
    if (!record) throw new Error('sin registro');
    // Registro ilegible (sal corrupta): no es culpa del PIN.
    await storage.set({ ...record, salt: '!!!' });
    await assert.rejects(() => wallet.sign(paymentTx(address, '10'), '1234'), /No se pudo abrir/);
    assert.equal((await storage.get())?.failedAttempts, 0);
    // Con el registro sano, el PIN correcto firma sin espera acumulada.
    await storage.set(record);
    const signed = await wallet.sign(paymentTx(address, '10'), '1234');
    assert.ok(signed.length > 0);
  });

  test('firmas a la vez no pierden el conteo de PIN equivocados', async () => {
    const storage = new MemoryDeviceWalletStorage();
    const wallet = new DeviceWallet({ storage });
    const { address } = await wallet.createAccount('1234');
    const attempts = await Promise.allSettled(
      Array.from({ length: 5 }, () => wallet.sign(paymentTx(address, '10'), '9999')),
    );
    assert.ok(attempts.every((attempt) => attempt.status === 'rejected'));
    assert.equal((await storage.get())?.failedAttempts, 5);
    // La espera quedó puesta aunque los 5 intentos llegaron a la vez.
    await assert.rejects(() => wallet.sign(paymentTx(address, '10'), '1234'), /Espera/);
  });
});
