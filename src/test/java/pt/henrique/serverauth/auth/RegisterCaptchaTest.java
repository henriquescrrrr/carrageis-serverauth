package pt.henrique.serverauth.auth;

import org.junit.jupiter.api.Test;

import java.util.Locale;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class RegisterCaptchaTest {

    private final UUID player = UUID.randomUUID();

    @Test
    void codeIsStableUntilCleared() {
        RegisterCaptcha c = new RegisterCaptcha(5);
        String code = c.codeFor(player);
        assertThat(code).hasSize(4).matches("[A-HJKMNP-Z2-9]{4}");
        assertThat(c.codeFor(player)).isEqualTo(code);
        c.clear(player);
        assertThat(c.codeFor(player)).hasSize(4);
    }

    @Test
    void acceptsTheCodeInAnyCase() {
        RegisterCaptcha c = new RegisterCaptcha(5);
        String code = c.codeFor(player);
        assertThat(c.check(player, code.toLowerCase(Locale.ROOT))).isEqualTo(RegisterCaptcha.Result.OK);
        assertThat(c.check(player, " " + code + " ")).isEqualTo(RegisterCaptcha.Result.OK);
    }

    @Test
    void missingCodeIsNotAFailure() {
        RegisterCaptcha c = new RegisterCaptcha(1);
        assertThat(c.check(player, null)).isEqualTo(RegisterCaptcha.Result.MISSING);
        assertThat(c.check(player, "")).isEqualTo(RegisterCaptcha.Result.MISSING);
    }

    @Test
    void kicksOnTheLastWrongAttempt() {
        RegisterCaptcha c = new RegisterCaptcha(3);
        String wrong = c.codeFor(player).equals("AAAA") ? "BBBB" : "AAAA";
        assertThat(c.check(player, wrong)).isEqualTo(RegisterCaptcha.Result.WRONG);
        assertThat(c.check(player, wrong)).isEqualTo(RegisterCaptcha.Result.WRONG);
        assertThat(c.check(player, wrong)).isEqualTo(RegisterCaptcha.Result.KICK);
    }

    @Test
    void zeroMeansNeverKick() {
        RegisterCaptcha c = new RegisterCaptcha(0);
        String wrong = c.codeFor(player).equals("AAAA") ? "BBBB" : "AAAA";
        for (int i = 0; i < 20; i++) {
            assertThat(c.check(player, wrong)).isEqualTo(RegisterCaptcha.Result.WRONG);
        }
    }
}
