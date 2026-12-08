package com.purbarun.crypto.service;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.SecureRandom;
import java.util.Base64;

@Service
public class EncryptionService {

	// FIX VP-03, VP-06: AES-256-GCM -- authenticated encryption.
	// - 256-bit key: brute-force infeasible (2^256 combinations)
	// - GCM mode: each encryption uses a unique random IV -- identical
	// plaintexts
	// produce completely different ciphertexts (contrast with ECB mode)
	// - Authentication tag: tampering with the ciphertext is detected on
	// decryption

	private static final int GCM_IV_LENGTH_BYTES = 12; // 96-bit IV -- NIST
														// recommended for GCM
	private static final int GCM_TAG_LENGTH_BITS = 128; // 128-bit
														// authentication tag

	private SecretKey aesKey;

	// Generates a fresh AES-256 key at startup.
	// In production: load this key from a KMS (AWS KMS, Azure Key Vault,
	// HashiCorp Vault).
	@PostConstruct
	void generateKey() throws Exception {
		KeyGenerator keyGen = KeyGenerator.getInstance("AES");
		keyGen.init(256, new SecureRandom());
		aesKey = keyGen.generateKey();
	}

	// Returns "base64(iv):base64(ciphertext + 128-bit auth tag)"
	public String encrypt(String plaintext) throws Exception {
		byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
		new SecureRandom().nextBytes(iv); // fresh random IV per encryption call

		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
		cipher.init(Cipher.ENCRYPT_MODE, aesKey,
				new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
		byte[] ciphertext = cipher.doFinal(plaintext.getBytes());

		return Base64.getEncoder().encodeToString(iv) + ":"
				+ Base64.getEncoder().encodeToString(ciphertext);
	}

	// Expects "base64(iv):base64(ciphertext + auth tag)"
	// Throws if the ciphertext has been tampered with (GCM authentication tag
	// mismatch)
	public String decrypt(String encrypted) throws Exception {
		String[] parts = encrypted.split(":");
		byte[] iv = Base64.getDecoder().decode(parts[0]);
		byte[] ciphertext = Base64.getDecoder().decode(parts[1]);

		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
		cipher.init(Cipher.DECRYPT_MODE, aesKey,
				new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
		return new String(cipher.doFinal(ciphertext));
	}
}
