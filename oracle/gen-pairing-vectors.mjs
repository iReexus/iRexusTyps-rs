import { writeFile } from 'fs/promises';
import { pathToFileURL } from 'url';
import { resolve } from 'path';

const [baileysLib, outPath] = process.argv.slice(2);
const load = (path) => import(pathToFileURL(resolve(baileysLib, path)).href);
const { configureSuccessfulPairing } = await load('Utils/validate-connection.js');
const { Curve, hmacSign } = await load('Utils/crypto.js');
const { WA_ADV_ACCOUNT_SIG_PREFIX } = await load('Defaults/index.js');
const { proto } = await import(pathToFileURL(resolve(baileysLib, '../WAProto/index.js')).href);

const hex = (buffer) => Buffer.from(buffer).toString('hex');

const identity = Curve.generateKeyPair();
const account = Curve.generateKeyPair();
const advSecret = Buffer.from(Curve.generateKeyPair().public);
const jid = '6281234567890:12@s.whatsapp.net';
const lid = '123456789012345:12@lid';

const deviceDetails = proto.ADVDeviceIdentity.encode({ rawId: 77, timestamp: 1764300000, keyIndex: 3 }).finish();
const accountSignature = Curve.sign(account.private, Buffer.concat([WA_ADV_ACCOUNT_SIG_PREFIX, deviceDetails, identity.public]));
const signedIdentity = proto.ADVSignedDeviceIdentity.encode({
  details: deviceDetails,
  accountSignatureKey: account.public,
  accountSignature,
}).finish();
const deviceIdentity = proto.ADVSignedDeviceIdentityHMAC.encode({
  details: signedIdentity,
  hmac: hmacSign(signedIdentity, advSecret),
}).finish();

const stanza = {
  tag: 'iq',
  attrs: { id: 'pair-1', type: 'set', from: 's.whatsapp.net' },
  content: [{
    tag: 'pair-success',
    attrs: {},
    content: [
      { tag: 'device-identity', attrs: {}, content: deviceIdentity },
      { tag: 'platform', attrs: { name: 'smba' } },
      { tag: 'device', attrs: { jid, lid } },
      { tag: 'biz', attrs: { name: 'iRexus Store' } },
    ],
  }],
};

const { creds, reply } = configureSuccessfulPairing(stanza, {
  advSecretKey: advSecret.toString('base64'),
  signedIdentityKey: identity,
  signalIdentities: [],
});
const replyIdentity = reply.content[0].content[0];

await writeFile(outPath, JSON.stringify({
  identityPrivate: hex(identity.private),
  identityPublic: hex(identity.public),
  advSecret: hex(advSecret),
  accountPublic: hex(account.public),
  deviceIdentity: hex(deviceIdentity),
  jid,
  lid,
  bizName: 'iRexus Store',
  platform: 'smba',
  replyKeyIndex: replyIdentity.attrs['key-index'],
  replyDetails: hex(proto.ADVSignedDeviceIdentity.decode(replyIdentity.content).details),
  replyAccountSignature: hex(proto.ADVSignedDeviceIdentity.decode(replyIdentity.content).accountSignature),
  replyHasSignatureKey: proto.ADVSignedDeviceIdentity.decode(replyIdentity.content).accountSignatureKey?.length > 0,
  storedAccount: hex(proto.ADVSignedDeviceIdentity.encode({ ...creds.account, deviceSignature: undefined }).finish()),
}, null, 2));
