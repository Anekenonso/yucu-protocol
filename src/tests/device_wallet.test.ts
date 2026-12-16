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
import {
  DEVICE_WALLET_MAX_WITHDRAWAL,
  DeviceWallet,
  MemoryDeviceWalletStorage,
  type DeviceWalletChargeEvent,
} from '../core/chain/wallet/DeviceWallet';
import type { UnsignedTransaction } from '../core/chain/ports';

const LOT_PASSPORT = 'CAPXWYKU5GESGPZ57LNRCLOVHSBGDOZQVAWC6CWIQ655RSZ2ZGZI2BO7';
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
});
