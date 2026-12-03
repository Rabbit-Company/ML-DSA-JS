import { describe, expect, test } from "bun:test";

import MlDsa from "../src/mldsa.ts";
import vectors from "./test-vectors.json";

const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (byte) => parseInt(byte, 16));
const toHex = (bytes: Uint8Array) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
const sets = { 44: MlDsa.ML_DSA_44, 65: MlDsa.ML_DSA_65, 87: MlDsa.ML_DSA_87 } as const;
const set = (level: number) => sets[level as keyof typeof sets];

describe("ML-DSA", () => {
	test.each(vectors.keyGen)("matches NIST key generation test $tcId", async (vector) => {
		expect(toHex(await set(vector.level).publicKey(hex(vector.seed)))).toBe(vector.pk);
	});

	test.each(vectors.sigGen)("verifies NIST signing test $tcId", async (vector) => {
		const valid = await set(vector.level).verify(hex(vector.signature), hex(vector.message), hex(vector.pk), { context: hex(vector.context) });
		expect(valid).toBe(true);
	});

	test.each(vectors.sigVer)("matches NIST verification test $tcId ($reason)", async (vector) => {
		const valid = await set(vector.level).verify(hex(vector.signature), hex(vector.message), hex(vector.pk), { context: hex(vector.context) });
		expect(valid).toBe(vector.valid);
	});

	test.each(Object.values(sets))("%o signs, verifies and never repeats a signature", async (parameters) => {
		const { publicKey, secretKey } = await parameters.generateKeyPair();
		expect(secretKey).toHaveLength(32);
		expect(publicKey).toHaveLength(parameters.PUBLIC_KEY_LENGTH);

		const first = await parameters.sign("4d7f2a9c1e8b", secretKey, { context: "passky" });
		const second = await parameters.sign("4d7f2a9c1e8b", secretKey, { context: "passky" });
		expect(first).toHaveLength(parameters.SIGNATURE_LENGTH);
		expect(toHex(first)).not.toBe(toHex(second));

		expect(await parameters.verify(first, "4d7f2a9c1e8b", publicKey, { context: "passky" })).toBe(true);
		expect(await parameters.verify(second, new TextEncoder().encode("4d7f2a9c1e8b"), publicKey, { context: new TextEncoder().encode("passky") })).toBe(true);
		expect(await parameters.verify(first, "4d7f2a9c1e8c", publicKey, { context: "passky" })).toBe(false);
		expect(await parameters.verify(first, "4d7f2a9c1e8b", publicKey, { context: "passkz" })).toBe(false);
		expect(await parameters.verify(first, "4d7f2a9c1e8b", publicKey)).toBe(false);
	});

	test("refuses changed signatures, other keys and other parameter sets", async () => {
		const signer = await MlDsa.ML_DSA_65.generateKeyPair();
		const other = await MlDsa.ML_DSA_65.generateKeyPair();
		const signature = await MlDsa.ML_DSA_65.sign("4d7f2a9c1e8b", signer.secretKey);

		for (const index of [0, 47, 48, 1000, 3308]) {
			const changed = signature.slice();
			changed[index]! ^= 1;
			expect(await MlDsa.ML_DSA_65.verify(changed, "4d7f2a9c1e8b", signer.publicKey)).toBe(false);
		}
		expect(await MlDsa.ML_DSA_65.verify(signature, "4d7f2a9c1e8b", other.publicKey)).toBe(false);
		expect(await MlDsa.ML_DSA_87.verify(signature, "4d7f2a9c1e8b", await MlDsa.ML_DSA_87.publicKey(signer.secretKey))).toBe(false);
	});

	test("refuses wrong lengths and long contexts", async () => {
		const { publicKey, secretKey } = await MlDsa.ML_DSA_65.generateKeyPair();
		const signature = await MlDsa.ML_DSA_65.sign("", secretKey, { context: new Uint8Array(255) });

		await expect(MlDsa.ML_DSA_65.publicKey(new Uint8Array(31))).rejects.toThrow("secret key must be 32 bytes");
		await expect(MlDsa.ML_DSA_65.sign("", new Uint8Array(33))).rejects.toThrow("secret key must be 32 bytes");
		await expect(MlDsa.ML_DSA_65.sign("", secretKey, { context: new Uint8Array(256) })).rejects.toThrow("context must be at most 255 bytes");
		expect(await MlDsa.ML_DSA_65.verify(signature, "", publicKey, { context: new Uint8Array(255) })).toBe(true);
		expect(await MlDsa.ML_DSA_65.verify(signature, "", publicKey, { context: new Uint8Array(256) })).toBe(false);
		expect(await MlDsa.ML_DSA_65.verify(signature.slice(1), "", publicKey, { context: new Uint8Array(255) })).toBe(false);
		expect(await MlDsa.ML_DSA_65.verify(signature, "", publicKey.slice(1), { context: new Uint8Array(255) })).toBe(false);
	});

	test("leaves the caller's secret key unchanged", async () => {
		const { secretKey } = await MlDsa.ML_DSA_65.generateKeyPair();
		const copy = secretKey.slice();
		await MlDsa.ML_DSA_65.sign("4d7f2a9c1e8b", secretKey);
		await MlDsa.ML_DSA_65.publicKey(secretKey);

		expect(secretKey).toEqual(copy);
	});
});
