import { writeFile } from 'fs/promises';
import { pathToFileURL } from 'url';
import { resolve } from 'path';

const [constantsPath, outPath] = process.argv.slice(2);
const { SINGLE_BYTE_TOKENS, DOUBLE_BYTE_TOKENS } = await import(pathToFileURL(resolve(constantsPath)).href);

const literal = (value) => JSON.stringify(value);
const single = SINGLE_BYTE_TOKENS.map(literal).join(',\n    ');
const double = DOUBLE_BYTE_TOKENS
  .map((dict) => `    [\n        ${dict.map(literal).join(',\n        ')},\n    ]`)
  .join(',\n');

const source = `pub const SINGLE_BYTE_TOKENS: [&str; ${SINGLE_BYTE_TOKENS.length}] = [
    ${single},
];

pub const DOUBLE_BYTE_TOKENS: [[&str; 256]; ${DOUBLE_BYTE_TOKENS.length}] = [
${double},
];
`;

await writeFile(outPath, source);
