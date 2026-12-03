const wasm = await Bun.file("./pkg/mldsa_wasm_bg.wasm").bytes();

const glue = await Bun.file("./pkg/mldsa_wasm.js").text();
const typed = glue.includes("@ts-self-types") ? glue : `/* @ts-self-types="./mldsa_wasm.d.ts" */\n${glue}`;

await Bun.write("./src/mldsa_wasm.js", typed);
await Bun.write("./src/mldsa_wasm.d.ts", Bun.file("./pkg/mldsa_wasm.d.ts"));
await Bun.write("./src/mldsa_wasm_base64.ts", `export default "${Buffer.from(wasm).toString("base64")}";\n`);
