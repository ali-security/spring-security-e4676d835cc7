/*
 * Copyright 2002-2016 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.security.core.token;

import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Date;

import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import org.springframework.security.crypto.codec.Utf8;
import org.springframework.util.ReflectionUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.AdditionalMatchers.aryEq;

/**
 * Tests {@link KeyBasedPersistenceTokenService}.
 *
 * @author Ben Alex
 */
public class KeyBasedPersistenceTokenServiceTests {

	private KeyBasedPersistenceTokenService getService() {
		SecureRandomFactoryBean fb = new SecureRandomFactoryBean();
		KeyBasedPersistenceTokenService service = new KeyBasedPersistenceTokenService();
		service.setServerSecret("MY:SECRET$$$#");
		service.setServerInteger(454545);
		try {
			SecureRandom rnd = fb.getObject();
			service.setSecureRandom(rnd);
			service.afterPropertiesSet();
		}
		catch (Exception ex) {
			throw new RuntimeException(ex);
		}
		return service;
	}

	@Test
	public void testOperationWithSimpleExtendedInformation() {
		KeyBasedPersistenceTokenService service = getService();
		Token token = service.allocateToken("Hello world");
		Token result = service.verifyToken(token.getKey());
		assertThat(result).isEqualTo(token);
	}

	@Test
	public void testOperationWithComplexExtendedInformation() {
		KeyBasedPersistenceTokenService service = getService();
		Token token = service.allocateToken("Hello:world:::");
		Token result = service.verifyToken(token.getKey());
		assertThat(result).isEqualTo(token);
	}

	@Test
	public void testOperationWithEmptyRandomNumber() {
		KeyBasedPersistenceTokenService service = getService();
		service.setPseudoRandomNumberBytes(0);
		Token token = service.allocateToken("Hello:world:::");
		Token result = service.verifyToken(token.getKey());
		assertThat(result).isEqualTo(token);
	}

	@Test
	public void testOperationWithNoExtendedInformation() {
		KeyBasedPersistenceTokenService service = getService();
		Token token = service.allocateToken("");
		Token result = service.verifyToken(token.getKey());
		assertThat(result).isEqualTo(token);
	}

	@Test
	public void testOperationWithMissingKey() {
		KeyBasedPersistenceTokenService service = getService();
		assertThatIllegalArgumentException().isThrownBy(() -> {
			Token token = new DefaultToken("", new Date().getTime(), "");
			service.verifyToken(token.getKey());
		});
	}

	@Test
	public void testOperationWithTamperedKey() {
		KeyBasedPersistenceTokenService service = getService();
		Token goodToken = service.allocateToken("");
		String fake = goodToken.getKey().toUpperCase();
		Token token = new DefaultToken(fake, new Date().getTime(), "");
		assertThatIllegalArgumentException().isThrownBy(() -> service.verifyToken(token.getKey()));
	}

	@Test
	public void verifyTokenWhenSignatureLastCharacterTamperedThenException() {
		KeyBasedPersistenceTokenService service = getService();
		Token goodToken = service.allocateToken("Hello world");
		String signature = signature(goodToken.getKey());
		String tamperedSignature = signature.substring(0, signature.length() - 1)
				+ tamper(signature.charAt(signature.length() - 1));
		String tamperedKey = replaceSignature(goodToken.getKey(), tamperedSignature);
		assertThatIllegalArgumentException().isThrownBy(() -> service.verifyToken(tamperedKey))
				.withMessage("Key verification failure");
	}

	@Test
	public void verifyTokenWhenSignatureFirstCharacterTamperedThenException() {
		KeyBasedPersistenceTokenService service = getService();
		Token goodToken = service.allocateToken("Hello world");
		String signature = signature(goodToken.getKey());
		String tamperedSignature = tamper(signature.charAt(0)) + signature.substring(1);
		String tamperedKey = replaceSignature(goodToken.getKey(), tamperedSignature);
		assertThatIllegalArgumentException().isThrownBy(() -> service.verifyToken(tamperedKey))
				.withMessage("Key verification failure");
	}

	@Test
	public void verifyTokenWhenSignatureTruncatedThenException() {
		KeyBasedPersistenceTokenService service = getService();
		Token goodToken = service.allocateToken("Hello world");
		String signature = signature(goodToken.getKey());
		String tamperedKey = replaceSignature(goodToken.getKey(), signature.substring(0, signature.length() - 1));
		assertThatIllegalArgumentException().isThrownBy(() -> service.verifyToken(tamperedKey))
				.withMessage("Key verification failure");
	}

	@Test
	public void verifyTokenWhenSignatureEmptyThenException() {
		KeyBasedPersistenceTokenService service = getService();
		Token goodToken = service.allocateToken("Hello world");
		String tamperedKey = replaceSignature(goodToken.getKey(), "");
		assertThatIllegalArgumentException().isThrownBy(() -> service.verifyToken(tamperedKey))
				.withMessage("Key verification failure");
	}

	@Test
	public void verifyTokenUsesConstantTimeComparison() {
		KeyBasedPersistenceTokenService service = getService();
		Token goodToken = service.allocateToken("Hello world");
		byte[] signature = Utf8.encode(signature(goodToken.getKey()));
		try (MockedStatic<MessageDigest> messageDigest = Mockito.mockStatic(MessageDigest.class,
				Mockito.CALLS_REAL_METHODS)) {
			assertThat(service.verifyToken(goodToken.getKey())).isEqualTo(goodToken);
			messageDigest.verify(() -> MessageDigest.isEqual(aryEq(signature), aryEq(signature)));
		}
	}

	@Test
	public void verifyTokenWhenSignatureTamperedUsesConstantTimeComparison() {
		KeyBasedPersistenceTokenService service = getService();
		Token goodToken = service.allocateToken("Hello world");
		String signature = signature(goodToken.getKey());
		String tamperedSignature = tamper(signature.charAt(0)) + signature.substring(1);
		String tamperedKey = replaceSignature(goodToken.getKey(), tamperedSignature);
		try (MockedStatic<MessageDigest> messageDigest = Mockito.mockStatic(MessageDigest.class,
				Mockito.CALLS_REAL_METHODS)) {
			assertThatIllegalArgumentException().isThrownBy(() -> service.verifyToken(tamperedKey))
					.withMessage("Key verification failure");
			messageDigest.verify(() -> MessageDigest.isEqual(aryEq(Utf8.encode(signature)),
					aryEq(Utf8.encode(tamperedSignature))));
		}
	}

	@Test
	public void isEqualWhenDifferentLengthThenFalse() {
		assertThat(isEqual("abc", "a")).isFalse();
		assertThat(isEqual("a", "abc")).isFalse();
	}

	@Test
	public void isEqualWhenNullAndNotEmptyThenFalse() {
		assertThat(isEqual(null, "a")).isFalse();
		assertThat(isEqual("a", null)).isFalse();
	}

	@Test
	public void isEqualWhenNullAndNullThenTrue() {
		assertThat(isEqual(null, null)).isTrue();
	}

	@Test
	public void isEqualWhenNullAndEmptyThenFalse() {
		assertThat(isEqual(null, "")).isFalse();
		assertThat(isEqual("", null)).isFalse();
	}

	@Test
	public void isEqualWhenNotEmptyAndEmptyThenFalse() {
		assertThat(isEqual("abc", "")).isFalse();
		assertThat(isEqual("", "abc")).isFalse();
	}

	@Test
	public void isEqualWhenEmptyAndEmptyThenTrue() {
		assertThat(isEqual("", "")).isTrue();
	}

	@Test
	public void isEqualWhenDifferentCaseThenFalse() {
		assertThat(isEqual("aBc", "abc")).isFalse();
	}

	@Test
	public void isEqualWhenSameThenTrue() {
		assertThat(isEqual("abcdef", "abcdef")).isTrue();
	}

	private static boolean isEqual(CharSequence expected, CharSequence actual) {
		Method isEqual = ReflectionUtils.findMethod(KeyBasedPersistenceTokenService.class, "isEqual",
				CharSequence.class, CharSequence.class);
		assertThat(isEqual).isNotNull();
		ReflectionUtils.makeAccessible(isEqual);
		return (Boolean) ReflectionUtils.invokeMethod(isEqual, null, expected, actual);
	}

	private static String signature(String key) {
		String payload = Utf8.decode(Base64.getDecoder().decode(Utf8.encode(key)));
		return payload.substring(payload.lastIndexOf(':') + 1);
	}

	private static String replaceSignature(String key, String signature) {
		String payload = Utf8.decode(Base64.getDecoder().decode(Utf8.encode(key)));
		String tamperedPayload = payload.substring(0, payload.lastIndexOf(':') + 1) + signature;
		return Utf8.decode(Base64.getEncoder().encode(Utf8.encode(tamperedPayload)));
	}

	private static char tamper(char c) {
		return (c == '0') ? '1' : '0';
	}

}
