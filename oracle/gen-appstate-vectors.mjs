import { writeFile } from 'fs/promises';
import { randomBytes } from 'crypto';
import { pathToFileURL } from 'url';
import { resolve } from 'path';

const [baileysLib, outPath] = process.argv.slice(2);
const load = (path) => import(pathToFileURL(resolve(baileysLib, path)).href);
const { encodeSyncdPatch, newLTHashState } = await load('Utils/chat-utils.js');
const { proto } = await import(pathToFileURL(resolve(baileysLib, '../WAProto/index.js')).href);
const { expandAppStateKeys, LTHashAntiTampering } = await import(
  pathToFileURL(resolve(baileysLib, '../node_modules/whatsapp-rust-bridge/dist/index.js')).href
);

const hex = (buffer) => Buffer.from(buffer).toString('hex');
const OP = proto.SyncdMutation.SyncdOperation;

const keyData = randomBytes(32);
const keyId = randomBytes(6);
const keyIdBase64 = keyId.toString('base64');
const getAppStateSyncKey = async (id) => (id === keyIdBase64 ? { keyData } : undefined);
const expanded = expandAppStateKeys(keyData);

const ltHash = new LTHashAntiTampering();
const first = randomBytes(32);
const second = randomBytes(32);
const added = ltHash.subtractThenAdd(Buffer.alloc(128), [], [first, second]);
const subtracted = ltHash.subtractThenAdd(Buffer.from(added), [first], []);

const steps = [
  { index: ['contact', '6281234567890@s.whatsapp.net'], syncAction: { timestamp: 1, contactAction: { fullName: 'Budi Gudang', firstName: 'Budi' } }, operation: OP.SET },
  { index: ['mute', '120363000000000000@g.us'], syncAction: { timestamp: 2, muteAction: { muted: true, muteEndTimestamp: 1800000000 } }, operation: OP.SET },
  { index: ['contact', '6281234567890@s.whatsapp.net'], syncAction: { timestamp: 3, contactAction: { fullName: 'Budi Gudang', firstName: 'Budi' } }, operation: OP.REMOVE },
];

let state = newLTHashState();
const patches = [];
for (const step of steps) {
  const { patch, state: next } = await encodeSyncdPatch({ type: 'regular_high', apiVersion: 2, ...step }, keyIdBase64, state, getAppStateSyncKey);
  patch.version = { version: next.version };
  patches.push({
    patch: hex(proto.SyncdPatch.encode(patch).finish()),
    index: step.index,
    operation: step.operation,
    version: next.version,
    hash: hex(next.hash),
    indexValueMap: Object.fromEntries(Object.entries(next.indexValueMap).map(([key, value]) => [key, hex(value.valueMac)])),
  });
  state = next;
}

await writeFile(outPath, JSON.stringify({
  keyData: hex(keyData),
  keyId: hex(keyId),
  expanded: {
    indexKey: hex(expanded.indexKey),
    valueEncryptionKey: hex(expanded.valueEncryptionKey),
    valueMacKey: hex(expanded.valueMacKey),
    snapshotMacKey: hex(expanded.snapshotMacKey),
    patchMacKey: hex(expanded.patchMacKey),
  },
  ltHash: { first: hex(first), second: hex(second), added: hex(added), subtracted: hex(subtracted) },
  collection: 'regular_high',
  patches,
}, null, 2));
