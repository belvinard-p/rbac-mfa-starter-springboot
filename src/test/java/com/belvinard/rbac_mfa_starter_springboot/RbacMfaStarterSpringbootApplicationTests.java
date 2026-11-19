package com.belvinard.rbac_mfa_starter_springboot;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

@Import(TestcontainersConfiguration.class)
@SpringBootTest
@ActiveProfiles("test")
class RbacMfaStarterSpringbootApplicationTests {

	@Test
	void contextLoads() {
	}

}
