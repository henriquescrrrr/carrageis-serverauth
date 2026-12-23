package pt.henrique.serverauth.security;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.core.Filter;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.config.LoggerConfig;
import org.apache.logging.log4j.core.filter.AbstractFilter;
import org.apache.logging.log4j.message.Message;
import org.apache.logging.log4j.message.ParameterizedMessage;

import java.util.regex.Pattern;

/**
 * Drops the server's own "&lt;player&gt; issued server command: /login ..." line.
 *
 * The server writes that line BEFORE PlayerCommandPreprocessEvent fires, so
 * {@code CommandRedactionListener} cancelling the event cannot stop it: without
 * this filter every password typed in /register or /login ends up in plain text
 * in logs/latest.log and in the panel console. The listener still logs its own
 * redacted line, so the audit trail survives.
 *
 * Also covers the aliases scanner bots try (/reg, /l, /log) even though this
 * plugin does not register them: the server logs unknown commands too.
 */
public final class ConsolePasswordFilter extends AbstractFilter {

    static final Pattern SENSITIVE = Pattern.compile(
            "issued server command: /(?:[\\w.-]+:)?"
                    + "(?:login|log|l|logon|register|reg|changepassword|changepass|cpw|"
                    + "2fa|twofa|totp|recover|recovery|authadmin|unregister|unreg)(?:\\s|$)",
            Pattern.CASE_INSENSITIVE);

    private LoggerConfig attachedTo;

    public ConsolePasswordFilter() {
        super(Filter.Result.DENY, Filter.Result.NEUTRAL);
    }

    public static boolean isSensitive(String message) {
        return message != null && SENSITIVE.matcher(message).find();
    }

    /** Adds the filter to the server's root logger config. Returns false if the
     *  logging backend is not log4j-core (nothing to attach to). */
    public boolean install() {
        if (!(LogManager.getRootLogger() instanceof Logger root)) return false;
        LoggerContext ctx = root.getContext();
        attachedTo = ctx.getConfiguration().getRootLogger();
        start();
        attachedTo.addFilter(this);
        return true;
    }

    public void uninstall() {
        if (attachedTo != null) {
            attachedTo.removeFilter(this);
            attachedTo = null;
        }
        stop();
    }

    private Result decide(String message) {
        return isSensitive(message) ? onMatch : onMismatch;
    }

    @Override
    public Result filter(LogEvent event) {
        Message m = event == null ? null : event.getMessage();
        return m == null ? onMismatch : decide(m.getFormattedMessage());
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, Message msg, Throwable t) {
        return msg == null ? onMismatch : decide(msg.getFormattedMessage());
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, Object msg, Throwable t) {
        return msg == null ? onMismatch : decide(msg.toString());
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, String msg, Object... params) {
        if (msg == null) return onMismatch;
        return decide(params == null || params.length == 0 ? msg : ParameterizedMessage.format(msg, params));
    }
}
