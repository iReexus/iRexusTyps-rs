import { writeFile } from 'fs/promises';
import { createRequire } from 'module';
import { resolve } from 'path';

const [baileysRoot, outPath] = process.argv.slice(2);
const require = createRequire(resolve(baileysRoot, 'package.json'));
const libsignal = require('libsignal');
const curve = libsignal.curve;

const hex = (buffer) => Buffer.from(buffer).toString('hex');
const raw = (pubKey) => pubKey.subarray(1);
const pair = (keyPair) => ({ private: hex(keyPair.privKey), public: hex(raw(keyPair.pubKey)) });

const memoryStorage = (identity, registrationId) => {
  const sessions = {};
  return {
    getOurIdentity: async () => identity,
    getOurRegistrationId: async () => registrationId,
    isTrustedIdentity: async () => true,
    loadSession: async (id) => sessions[id],
    storeSession: async (id, record) => { sessions[id] = record; },
    loadPreKey: async () => undefined,
    loadSignedPreKey: async () => undefined,
    removePreKey: async () => {},
  };
};

const runConversation = async (withPreKey) => {
  const aliceIdentity = curve.generateKeyPair();
  const bobIdentity = curve.generateKeyPair();
  const bobSignedPreKey = curve.generateKeyPair();
  const bobPreKey = curve.generateKeyPair();
  const storage = memoryStorage(aliceIdentity, 1111);
  const bobAddress = new libsignal.ProtocolAddress('bob', 0);
  await new libsignal.SessionBuilder(storage, bobAddress).initOutgoing({
    registrationId: 2222,
    identityKey: bobIdentity.pubKey,
    signedPreKey: { keyId: 3, publicKey: bobSignedPreKey.pubKey, signature: curve.calculateSignature(bobIdentity.privKey, bobSignedPreKey.pubKey) },
    preKey: withPreKey ? { keyId: 44, publicKey: bobPreKey.pubKey } : undefined,
  });
  const cipher = new libsignal.SessionCipher(storage, bobAddress);
  const messages = [];
  for (const text of ['first', 'second', 'third']) {
    const { type, body } = await cipher.encrypt(Buffer.from(text));
    messages.push({ type, body: hex(Buffer.from(body, 'binary')), text });
  }
  return {
    withPreKey,
    aliceIdentityPublic: hex(raw(aliceIdentity.pubKey)),
    bobIdentity: pair(bobIdentity),
    bobSignedPreKey: pair(bobSignedPreKey),
    bobPreKey: pair(bobPreKey),
    messages,
  };
};

await writeFile(outPath, JSON.stringify([await runConversation(true), await runConversation(false)], null, 2));
