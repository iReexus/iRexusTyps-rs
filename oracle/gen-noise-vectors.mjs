import { writeFile } from 'fs/promises';
import { pathToFileURL } from 'url';
import { resolve } from 'path';

const [baileysLib, outPath] = process.argv.slice(2);
const load = (path) => import(pathToFileURL(resolve(baileysLib, path)).href);
const { makeNoiseHandler } = await load('Utils/noise-handler.js');
const { Curve } = await load('Utils/crypto.js');
const { NOISE_WA_HEADER } = await load('Defaults/index.js');

const logger = { level: 'silent', child: () => logger, trace: () => {}, debug: () => {}, info: () => {} };
const hex = (buffer) => Buffer.from(buffer).toString('hex');
const bytes = (text) => Buffer.from(text, 'utf8');

const ephemeral = Curve.generateKeyPair();
const peer = Curve.generateKeyPair();

const runTranscript = (routingInfo) => {
  const handler = makeNoiseHandler({ keyPair: ephemeral, NOISE_HEADER: NOISE_WA_HEADER, logger, routingInfo });
  handler.authenticate(bytes('server-ephemeral'));
  handler.mixIntoKey(Curve.sharedKey(ephemeral.private, peer.public));
  const first = handler.encrypt(bytes('static-key'));
  handler.mixIntoKey(bytes('second-mix'));
  const second = handler.encrypt(bytes('client-payload'));
  return { handler, first, second };
};

const plain = runTranscript(undefined);
const plainFirstFrame = plain.handler.encodeFrame(bytes('before-transport'));
await plain.handler.finishInit();
const transportFrames = [plain.handler.encodeFrame(bytes('frame-one')), plain.handler.encodeFrame(bytes('frame-two'))];

const routed = runTranscript(Buffer.from('0a0b0c', 'hex'));
const routedFirstFrame = routed.handler.encodeFrame(bytes('hello'));

const signer = Curve.generateKeyPair();
const message = bytes('xeddsa message');

await writeFile(outPath, JSON.stringify({
  ephemeralPrivate: hex(ephemeral.private),
  ephemeralPublic: hex(ephemeral.public),
  peerPublic: hex(peer.public),
  sharedKey: hex(Curve.sharedKey(ephemeral.private, peer.public)),
  first: hex(plain.first),
  second: hex(plain.second),
  plainFirstFrame: hex(plainFirstFrame),
  transportFrames: transportFrames.map(hex),
  routedFirstFrame: hex(routedFirstFrame),
  signerPublic: hex(signer.public),
  message: hex(message),
  signature: hex(Curve.sign(signer.private, message)),
}, null, 2));
