// Puts <name>.br next to the scripts and styles in a directory: node compress.mjs <directory>
// For the portal, whose server (dmz/files.go) compresses nothing itself.
import {readdirSync, readFileSync, writeFileSync} from "node:fs";
import {join} from "node:path";
import {brotliCompressSync, constants} from "node:zlib";

const directory = process.argv[2];

for (const name of readdirSync(directory, {recursive: true})) {
    if (!/\.(js|css)$/.test(name)) {
        continue;
    }

    const content = readFileSync(join(directory, name));
    const compressed = brotliCompressSync(content, {params: {[constants.BROTLI_PARAM_SIZE_HINT]: content.length}});

    if (compressed.length < content.length) {
        writeFileSync(join(directory, `${name}.br`), compressed);
        console.log(`${name}: ${content.length} -> ${compressed.length} bytes`);
    }
}
