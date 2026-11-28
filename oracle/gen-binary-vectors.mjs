import { writeFile } from 'fs/promises';
import { pathToFileURL } from 'url';
import { resolve } from 'path';

const [baileysLib, outPath] = process.argv.slice(2);
const { encodeBinaryNode, decodeBinaryNode } = await import(pathToFileURL(resolve(baileysLib, 'WABinary/index.js')).href);

const node = (tag, attrs = [], content = null) => ({ tag, attrs, content });
const text = (value) => ({ text: value });
const bytes = (hex) => ({ bytes: hex });
const nodes = (list) => ({ nodes: list });

const cases = [
  node('iq'),
  node('iq', [['id', '1234'], ['type', 'get'], ['xmlns', 'w:p'], ['to', 's.whatsapp.net']], nodes([node('ping')])),
  node('message', [['to', '6281234567890@s.whatsapp.net'], ['id', '3EB0ABCDEF123456'], ['type', 'text']]),
  node('message', [['to', '120363012345678901@g.us'], ['participant', '100223665848363:12@lid']]),
  node('receipt', [['to', '6281234567890:3@s.whatsapp.net'], ['from', '@s.whatsapp.net']]),
  node('presence', [['name', 'iRexus Bot'], ['type', 'available'], ['agent', '123_1:2@s.whatsapp.net']]),
  node('enc', [['v', '2'], ['type', 'pkmsg']], bytes('00010203fffefd')),
  node('enc', [['type', 'skmsg']], bytes('ab'.repeat(300))),
  node('note', [['odd', '12345'], ['dash', '1-2.3'], ['hex', 'ABCDEF0123'], ['lowerhex', 'abcdef'], ['empty', '']], text('Halo dunia, unicode: é 日本 \u{1F600}')),
  node('long', [['value', 'x'.repeat(400)]], text('9'.repeat(127))),
  node('toolong', [['value', '9'.repeat(255)]], text('1'.repeat(254))),
  node('list', [], nodes(Array.from({ length: 300 }, (_, i) => node('item', [['n', String(i)]])))),
  node('nested', [], nodes([node('a', [], nodes([node('b', [], nodes([node('c', [['x', 'read-self']], text('heartbeat'))]))]))])),
  node('mail', [['addr', 'user@example.com'], ['host', 'interop']], nodes([])),
];

const toBaileys = ({ tag, attrs, content }) => ({
  tag,
  attrs: Object.fromEntries(attrs),
  content: content === null
    ? undefined
    : 'text' in content
      ? content.text
      : 'bytes' in content
        ? Buffer.from(content.bytes, 'hex')
        : content.nodes.map(toBaileys),
});

const fromBaileys = ({ tag, attrs, content }) => ({
  tag,
  attrs: Object.entries(attrs),
  content: content === undefined
    ? null
    : typeof content === 'string'
      ? text(content)
      : Buffer.isBuffer(content) || content instanceof Uint8Array
        ? bytes(Buffer.from(content).toString('hex'))
        : nodes(content.map(fromBaileys)),
});

const vectors = [];
for (const input of cases) {
  const encoded = encodeBinaryNode(toBaileys(input));
  const decoded = fromBaileys(await decodeBinaryNode(encoded));
  vectors.push({ input, encoded: encoded.toString('hex'), decoded });
}

await writeFile(outPath, JSON.stringify(vectors));
