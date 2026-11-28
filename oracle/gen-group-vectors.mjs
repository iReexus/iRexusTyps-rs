import { writeFile } from 'fs/promises';
import { pathToFileURL } from 'url';
import { resolve } from 'path';

const [baileysLib, outPath] = process.argv.slice(2);
const { GroupCipher, GroupSessionBuilder, SenderKeyName, SenderKeyRecord } = await import(
  pathToFileURL(resolve(baileysLib, 'Signal/Group/index.js')).href
);

const hex = (buffer) => Buffer.from(buffer).toString('hex');
const records = {};
const store = {
  loadSenderKey: async (name) => records[name.toString()] || new SenderKeyRecord(),
  storeSenderKey: async (name, record) => { records[name.toString()] = record; },
};
const name = new SenderKeyName('120363000000000000@g.us', { id: '111_1', deviceId: 5, toString: () => '111_1.5' });
const distribution = await new GroupSessionBuilder(store).create(name);
const cipher = new GroupCipher(store, name);
const messages = [];
for (const text of ['alpha', 'beta', 'gamma', 'delta']) {
  messages.push({ text, body: hex(await cipher.encrypt(Buffer.from(text))) });
}

await writeFile(outPath, JSON.stringify({ distribution: hex(distribution.serialize()), messages }, null, 2));
