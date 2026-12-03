/**
 * ML-DSA post-quantum signatures (FIPS 204), compiled to WebAssembly from the RustCrypto `ml-dsa` crate.
 *
 * All three parameter sets are available: ML-DSA-44, ML-DSA-65 and ML-DSA-87. Secret keys are the 32 byte seed of
 * FIPS 204 key generation. Signing is hedged: every signature mixes in fresh randomness from the platform's
 * cryptographic random generator. Secret keys and randomness are wiped from WebAssembly memory after every call.
 *
 * @example
 * ```ts
 * import MlDsa from "@rabbit-company/ml-dsa";
 *
 * const { publicKey, secretKey } = await MlDsa.ML_DSA_65.generateKeyPair();
 * const signature = await MlDsa.ML_DSA_65.sign("4d7f2a9c1e8b", secretKey);
 * const valid = await MlDsa.ML_DSA_65.verify(signature, "4d7f2a9c1e8b", publicKey);
 * ```
 *
 * @module
 */
import init, { mldsa_public_key, mldsa_sign, mldsa_verify } from "./mldsa_wasm.js";
import wasm from "./mldsa_wasm_base64.ts";

/** ML-DSA key generation, signing and verification. */
export namespace MlDsa {
	/** Secret key (seed) length in bytes, the same for every parameter set. */
	export const SECRET_KEY_LENGTH = 32;
	/** The longest context string FIPS 204 allows, in bytes. */
	export const MAX_CONTEXT_LENGTH = 255;

	/** A secret key and the public key that belongs to it. */
	export interface KeyPair {
		/** The public key to share. */
		publicKey: Uint8Array;
		/** The 32 byte secret key (seed) to keep private. */
		secretKey: Uint8Array;
	}

	/** Options for signing and verifying. */
	export interface Options {
		/**
		 * The FIPS 204 context string, at most 255 bytes. Text is encoded as UTF-8. A signature only verifies with the
		 * context it was made with, so a different context for each kind of message keeps signatures from being reused
		 * for another purpose. Empty by default.
		 */
		context?: string | Uint8Array;
	}

	/** One ML-DSA parameter set. */
	export interface ParameterSet {
		/** The parameter set's name, such as `ML-DSA-65`. */
		readonly name: string;
		/** Public key length in bytes. */
		readonly PUBLIC_KEY_LENGTH: number;
		/** Signature length in bytes. */
		readonly SIGNATURE_LENGTH: number;

		/**
		 * Creates a random secret key with the platform's cryptographic random generator, and its public key.
		 *
		 * @returns {Promise<KeyPair>} The new key pair.
		 *
		 * @example
		 * ```ts
		 * const { publicKey, secretKey } = await MlDsa.ML_DSA_65.generateKeyPair();
		 * ```
		 */
		generateKeyPair(): Promise<KeyPair>;

		/**
		 * Computes the public key of a secret key.
		 *
		 * @param {Uint8Array} secretKey - A 32 byte secret key.
		 * @returns {Promise<Uint8Array>} The public key. Rejects with `secret key must be 32 bytes` for other lengths.
		 *
		 * @example
		 * ```ts
		 * const { secretKey } = await MlDsa.ML_DSA_65.generateKeyPair();
		 * const publicKey = await MlDsa.ML_DSA_65.publicKey(secretKey);
		 * ```
		 */
		publicKey(secretKey: Uint8Array): Promise<Uint8Array>;

		/**
		 * Signs a message with fresh randomness, so signing the same message twice gives two different signatures.
		 *
		 * @param {string | Uint8Array} message - The message. Text is encoded as UTF-8.
		 * @param {Uint8Array} secretKey - The 32 byte secret key.
		 * @param {Options} [options] - The context string.
		 * @returns {Promise<Uint8Array>} The signature. Rejects with `secret key must be 32 bytes` or `context must be at most 255 bytes`.
		 *
		 * @example
		 * ```ts
		 * const { secretKey } = await MlDsa.ML_DSA_65.generateKeyPair();
		 * const signature = await MlDsa.ML_DSA_65.sign("4d7f2a9c1e8b", secretKey, { context: "my-app invoice v1" });
		 * ```
		 */
		sign(message: string | Uint8Array, secretKey: Uint8Array, options?: Options): Promise<Uint8Array>;

		/**
		 * Checks a signature. Wrong lengths, another context and signatures from another parameter set are refused.
		 *
		 * @param {Uint8Array} signature - The signature.
		 * @param {string | Uint8Array} message - The signed message. Text is encoded as UTF-8.
		 * @param {Uint8Array} publicKey - The public key of the signer.
		 * @param {Options} [options] - The context string the signature was made with.
		 * @returns {Promise<boolean>} `true` only when the signature is valid.
		 *
		 * @example
		 * ```ts
		 * const { publicKey, secretKey } = await MlDsa.ML_DSA_65.generateKeyPair();
		 * const signature = await MlDsa.ML_DSA_65.sign("4d7f2a9c1e8b", secretKey, { context: "my-app invoice v1" });
		 * await MlDsa.ML_DSA_65.verify(signature, "4d7f2a9c1e8b", publicKey, { context: "my-app invoice v1" }); // true
		 * await MlDsa.ML_DSA_65.verify(signature, "4d7f2a9c1e8b", publicKey); // false: another context
		 * ```
		 */
		verify(signature: Uint8Array, message: string | Uint8Array, publicKey: Uint8Array, options?: Options): Promise<boolean>;
	}

	const encoder = new TextEncoder();
	let loading: Promise<unknown> | null = null;

	function load(): Promise<unknown> {
		loading ??= init({ module_or_path: fromBase64(wasm) }).catch((error) => {
			loading = null;
			throw error;
		});
		return loading;
	}

	function bytes(value: string | Uint8Array | undefined): Uint8Array {
		if (value === undefined) return new Uint8Array(0);
		return typeof value === "string" ? encoder.encode(value) : value;
	}

	function failure(error: unknown): Error {
		return new Error(typeof error === "string" ? error : "signing failed");
	}

	function fromBase64(text: string): Uint8Array {
		return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
	}

	function parameterSet(level: 44 | 65 | 87, publicKeyLength: number, signatureLength: number): ParameterSet {
		async function publicKey(secretKey: Uint8Array): Promise<Uint8Array> {
			await load();
			try {
				return mldsa_public_key(level, secretKey);
			} catch (error) {
				throw failure(error);
			}
		}

		return Object.freeze({
			name: `ML-DSA-${level}`,
			PUBLIC_KEY_LENGTH: publicKeyLength,
			SIGNATURE_LENGTH: signatureLength,

			async generateKeyPair(): Promise<KeyPair> {
				const secretKey = crypto.getRandomValues(new Uint8Array(SECRET_KEY_LENGTH));
				return { publicKey: await publicKey(secretKey), secretKey };
			},

			publicKey,

			async sign(message: string | Uint8Array, secretKey: Uint8Array, options?: Options): Promise<Uint8Array> {
				await load();
				const randomness = crypto.getRandomValues(new Uint8Array(32));
				try {
					return mldsa_sign(level, secretKey, bytes(message), bytes(options?.context), randomness);
				} catch (error) {
					throw failure(error);
				} finally {
					randomness.fill(0);
				}
			},

			async verify(signature: Uint8Array, message: string | Uint8Array, publicKey: Uint8Array, options?: Options): Promise<boolean> {
				await load();
				return mldsa_verify(level, publicKey, bytes(message), bytes(options?.context), signature);
			},
		});
	}

	/** ML-DSA-44: NIST security category 2. 1,312 byte public keys and 2,420 byte signatures. */
	export const ML_DSA_44: ParameterSet = parameterSet(44, 1312, 2420);
	/** ML-DSA-65: NIST security category 3. 1,952 byte public keys and 3,309 byte signatures. */
	export const ML_DSA_65: ParameterSet = parameterSet(65, 1952, 3309);
	/** ML-DSA-87: NIST security category 5, the level CNSA 2.0 requires. 2,592 byte public keys and 4,627 byte signatures. */
	export const ML_DSA_87: ParameterSet = parameterSet(87, 2592, 4627);
}

export default MlDsa;
