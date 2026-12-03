/** ML-DSA key generation, signing and verification. */
export declare namespace MlDsa {
	/** Secret key (seed) length in bytes, the same for every parameter set. */
	const SECRET_KEY_LENGTH = 32;
	/** The longest context string FIPS 204 allows, in bytes. */
	const MAX_CONTEXT_LENGTH = 255;
	/** A secret key and the public key that belongs to it. */
	interface KeyPair {
		/** The public key to share. */
		publicKey: Uint8Array;
		/** The 32 byte secret key (seed) to keep private. */
		secretKey: Uint8Array;
	}
	/** Options for signing and verifying. */
	interface Options {
		/**
		 * The FIPS 204 context string, at most 255 bytes. Text is encoded as UTF-8. A signature only verifies with the
		 * context it was made with, so a different context for each kind of message keeps signatures from being reused
		 * for another purpose. Empty by default.
		 */
		context?: string | Uint8Array;
	}
	/** One ML-DSA parameter set. */
	interface ParameterSet {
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
	/** ML-DSA-44: NIST security category 2. 1,312 byte public keys and 2,420 byte signatures. */
	const ML_DSA_44: ParameterSet;
	/** ML-DSA-65: NIST security category 3. 1,952 byte public keys and 3,309 byte signatures. */
	const ML_DSA_65: ParameterSet;
	/** ML-DSA-87: NIST security category 5, the level CNSA 2.0 requires. 2,592 byte public keys and 4,627 byte signatures. */
	const ML_DSA_87: ParameterSet;
}

export { MlDsa as default };

export {};
