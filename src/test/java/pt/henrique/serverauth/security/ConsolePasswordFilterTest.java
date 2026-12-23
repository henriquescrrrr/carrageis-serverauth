package pt.henrique.serverauth.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ConsolePasswordFilterTest {

    @Test
    void dropsAuthCommandsAndTheAliasesBotsTry() {
        for (String cmd : new String[]{
                "/register abc123 abc123", "/register abc123 abc123 K7Q2", "/reg abc abc", "/login abc",
                "/l abc", "/log abc", "/LOGIN abc", "/serverauth:login abc", "/changepassword a b c",
                "/cpw a b c", "/2fa code 123456", "/recover answer cat", "/recovery setanswer cat",
                "/authadmin setpassword bob x 123456", "/register"}) {
            assertThat(ConsolePasswordFilter.isSensitive("ShyPanda3216 issued server command: " + cmd))
                    .as(cmd).isTrue();
        }
    }

    @Test
    void keepsEverythingElse() {
        for (String cmd : new String[]{"/market", "/logblock lookup", "/lb tool", "/list", "/registry",
                "/gamemode creative", "/sell", "/tph dc"}) {
            assertThat(ConsolePasswordFilter.isSensitive("tigx9875 issued server command: " + cmd))
                    .as(cmd).isFalse();
        }
        assertThat(ConsolePasswordFilter.isSensitive("[ServerAUTH] ShyPanda3216 used /register [REDACTED] [REDACTED]"))
                .isFalse();
        assertThat(ConsolePasswordFilter.isSensitive(null)).isFalse();
    }
}
