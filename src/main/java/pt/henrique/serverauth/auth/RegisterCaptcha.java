package pt.henrique.serverauth.auth;

import java.security.SecureRandom;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Short code an unregistered player must append to /register.
 *
 * Offline-mode servers are found by internet-wide scanners that join, fire a
 * blind "/register x x" and leave. The code is shown in chat and in the title,
 * so a person reads it in a second while a script that never parses the screen
 * gets nowhere. One code per player per connection; it is dropped on quit.
 */
public final class RegisterCaptcha {

    /** No 0/O, 1/I/L: the code is read off a title and typed by hand. */
    private static final char[] ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789".toCharArray();
    private static final int LENGTH = 4;

    public enum Result { OK, MISSING, WRONG, KICK }

    private final SecureRandom random = new SecureRandom();
    private final Map<UUID, String> codes = new ConcurrentHashMap<>();
    private final Map<UUID, Integer> failures = new ConcurrentHashMap<>();
    private final int maxAttempts;

    public RegisterCaptcha(int maxAttempts) {
        this.maxAttempts = maxAttempts;
    }

    public String codeFor(UUID player) {
        return codes.computeIfAbsent(player, id -> newCode());
    }

    /**
     * @param input the third /register argument, or null when the player left it out
     */
    public Result check(UUID player, String input) {
        String expected = codeFor(player);
        if (input == null || input.isBlank()) return Result.MISSING;
        if (expected.equals(input.trim().toUpperCase(Locale.ROOT))) {
            failures.remove(player);
            return Result.OK;
        }
        int n = failures.merge(player, 1, Integer::sum);
        return maxAttempts > 0 && n >= maxAttempts ? Result.KICK : Result.WRONG;
    }

    public void clear(UUID player) {
        codes.remove(player);
        failures.remove(player);
    }

    private String newCode() {
        char[] out = new char[LENGTH];
        for (int i = 0; i < LENGTH; i++) {
            out[i] = ALPHABET[random.nextInt(ALPHABET.length)];
        }
        return new String(out);
    }
}
