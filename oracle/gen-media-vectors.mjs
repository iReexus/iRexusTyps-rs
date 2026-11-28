import { readFile, rm, writeFile } from 'fs/promises';
import { randomBytes } from 'crypto';
import { pathToFileURL } from 'url';
import { resolve } from 'path';

const [baileysLib, outPath] = process.argv.slice(2);
const { encryptedStream } = await import(pathToFileURL(resolve(baileysLib, 'Utils/messages-media.js')).href);

const hex = (buffer) => Buffer.from(buffer).toString('hex');
const cases = [];
for (const [mediaType, length] of [['image', 1000], ['video', 64], ['audio', 17], ['document', 0], ['sticker', 4096], ['md-msg-hist', 333], ['md-app-state', 48]]) {
  const plaintext = randomBytes(length);
  const result = await encryptedStream(plaintext, mediaType);
  const encrypted = await readFile(result.encFilePath);
  await rm(result.encFilePath, { force: true });
  cases.push({
    mediaType,
    plaintext: hex(plaintext),
    mediaKey: hex(result.mediaKey),
    encrypted: hex(encrypted),
    fileSha256: hex(result.fileSha256),
    fileEncSha256: hex(result.fileEncSha256),
  });
}

await writeFile(outPath, JSON.stringify(cases, null, 2));
