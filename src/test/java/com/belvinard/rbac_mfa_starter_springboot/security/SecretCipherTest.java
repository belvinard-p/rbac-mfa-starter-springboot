package com.belvinard.rbac_mfa_starter_springboot.security;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SecretCipherTest {

    private static final String KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

    @Test
    void aSecretIsReadableOnlyForItsOwner() {
        SecretCipher cipher = cipher(KEY);

        String stored = cipher.encrypt("JBSWY3DPEHPK3PXP", 1L);

        assertThat(stored).doesNotContain("JBSWY3DPEHPK3PXP").isNotEqualTo(cipher.encrypt("JBSWY3DPEHPK3PXP", 1L));
        assertThat(cipher.decrypt(stored, 1L)).isEqualTo("JBSWY3DPEHPK3PXP");
        assertThatThrownBy(() -> cipher.decrypt(stored, 2L)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void aMissingShortOrUnreadableKeyStopsTheApplication() {
        for (String key : new String[]{"", "c2hvcnQ=", "not base64 !"}) {
            assertThatThrownBy(() -> cipher(key)).hasMessageContaining("MFA_ENCRYPTION_KEY");
        }
    }

    private static SecretCipher cipher(String key) {
        SecretCipher cipher = new SecretCipher();
        ReflectionTestUtils.setField(cipher, "encodedKey", key);
        ReflectionTestUtils.invokeMethod(cipher, "loadKey");
        return cipher;
    }
}
