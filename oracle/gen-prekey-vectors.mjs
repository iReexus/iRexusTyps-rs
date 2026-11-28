import { writeFile } from 'fs/promises';
import { pathToFileURL } from 'url';
import { resolve } from 'path';

const [baileysLib, outPath] = process.argv.slice(2);
const load = (path) => import(pathToFileURL(resolve(baileysLib, path)).href);
const { getNextPreKeysNode } = await load('Utils/signal.js');
const { Curve, signedKeyPair } = await load('Utils/crypto.js');
const { encodeBinaryNode } = await load('WABinary/encode.js');

const hex = (buffer) => Buffer.from(buffer).toString('hex');
const pair = (keyPair) => ({ private: hex(keyPair.private), public: hex(keyPair.public) });

const memoryKeys = (initial) => {
  const preKeys = { ...initial };
  let generated = 0;
  return {
    get: async (type, ids) => Object.fromEntries(ids.filter((id) => preKeys[id]).map((id) => [id, preKeys[id]])),
    set: async (data) => {
      for (const [id, value] of Object.entries(data['pre-key'] || {})) {
        preKeys[id] = value;
        generated += 1;
      }
    },
    generated: () => generated,
  };
};

const signedIdentityKey = Curve.generateKeyPair();
const signedPreKey = await signedKeyPair(signedIdentityKey, 7);
const baseCreds = { registrationId: 12345, signedIdentityKey, signedPreKey };

const stored = {};
for (let id = 1; id <= 5; id++) {
  stored[id] = Curve.generateKeyPair();
}
const fixedKeys = memoryKeys(stored);
const { node: fixedNode, update: fixedUpdate } = await getNextPreKeysNode(
  { creds: { ...baseCreds, nextPreKeyId: 6, firstUnuploadedPreKeyId: 1 }, keys: fixedKeys },
  5,
);

const counterCases = [];
for (const [nextPreKeyId, firstUnuploadedPreKeyId, count] of [[1, 1, 812], [813, 813, 5], [10, 4, 5], [20, 4, 5], [813, 1, 812]]) {
  const keys = memoryKeys({});
  const { update, node } = await getNextPreKeysNode({ creds: { ...baseCreds, nextPreKeyId, firstUnuploadedPreKeyId }, keys }, count);
  counterCases.push({ nextPreKeyId, firstUnuploadedPreKeyId, count, update, generated: keys.generated(), listed: node.content[3].content.length });
}

await writeFile(outPath, JSON.stringify({
  registrationId: baseCreds.registrationId,
  signedIdentityKey: pair(signedIdentityKey),
  signedPreKey: { keyId: 7, keyPair: pair(signedPreKey.keyPair), signature: hex(signedPreKey.signature) },
  storedPreKeys: Object.fromEntries(Object.entries(stored).map(([id, keyPair]) => [id, pair(keyPair)])),
  fixedUpdate,
  fixedNode: hex(encodeBinaryNode(fixedNode)),
  counterCases,
}, null, 2));
