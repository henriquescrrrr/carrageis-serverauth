package pt.henrique.serverauth.commands;

import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import pt.henrique.serverauth.auth.AuthService;
import pt.henrique.serverauth.auth.RegisterCaptcha;
import pt.henrique.serverauth.config.PluginConfig;
import pt.henrique.serverauth.i18n.MessageService;

import java.util.Map;

public final class RegisterCommand extends BaseCommand {

    private final PluginConfig cfg;
    private final AuthService auth;

    public RegisterCommand(PluginConfig cfg, MessageService msg, AuthService auth) {
        super(msg);
        this.cfg = cfg;
        this.auth = auth;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!requirePerm(sender)) return true;
        Player p = requirePlayer(sender);
        if (p == null) return true;

        if (args.length < 2) {
            auth.sendRegisterUsage(p);
            return true;
        }

        RegisterCaptcha captcha = auth.registerCaptcha();
        if (captcha != null) {
            RegisterCaptcha.Result result = captcha.check(p.getUniqueId(), args.length >= 3 ? args[2] : null);
            Map<String, String> code = Map.of("code", captcha.codeFor(p.getUniqueId()));
            switch (result) {
                case MISSING -> {
                    msg.send(p, "register.captcha-missing", code);
                    return true;
                }
                case WRONG -> {
                    msg.send(p, "register.captcha-wrong", code);
                    return true;
                }
                case KICK -> {
                    captcha.clear(p.getUniqueId());
                    p.kick(LegacyComponentSerializer.legacySection().deserialize(msg.raw(p, "register.captcha-kick")));
                    return true;
                }
                case OK -> { }
            }
        }

        auth.register(p, args[0], args[1]);
        return true;
    }
}

