package pt.henrique.serverauth.listeners;

import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.plugin.Plugin;
import pt.henrique.serverauth.api.events.PlayerFullyAuthenticatedEvent;
import pt.henrique.serverauth.auth.AuthService;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Keeps a player out of everyone else's sight until they log in.
 *
 * The join message (set by a chat plugin at NORMAL) is held back and broadcast
 * only on {@link PlayerFullyAuthenticatedEvent}; until then the player is hidden
 * from the tab list and the world. A scanner bot that joins and leaves without
 * logging in produces no join message, no quit message and no tab entry.
 */
public final class JoinVisibilityListener implements Listener {

    private final Plugin plugin;
    private final AuthService auth;

    /** Players still waiting to log in, with the join message held back (empty when there was none). */
    private final Map<UUID, Optional<Component>> pending = new ConcurrentHashMap<>();

    public JoinVisibilityListener(Plugin plugin, AuthService auth) {
        this.plugin = plugin;
        this.auth = auth;
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onJoin(PlayerJoinEvent e) {
        Player p = e.getPlayer();

        // The newcomer must not see players who are still logging in either.
        for (Player other : Bukkit.getOnlinePlayers()) {
            if (other != p && pending.containsKey(other.getUniqueId())) {
                p.hidePlayer(plugin, other);
            }
        }

        if (auth.isAuthenticated(p)) return;

        pending.put(p.getUniqueId(), Optional.ofNullable(e.joinMessage()));
        e.joinMessage(null);
        for (Player other : Bukkit.getOnlinePlayers()) {
            if (other != p) other.hidePlayer(plugin, p);
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onAuthenticated(PlayerFullyAuthenticatedEvent e) {
        reveal(e.getPlayer(), true);
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onQuit(PlayerQuitEvent e) {
        Player p = e.getPlayer();
        if (!pending.containsKey(p.getUniqueId())) return;
        e.quitMessage(null);
        // Viewers remember hidden players by UUID; clear it so a later, real
        // login by the same name is not invisible to them.
        reveal(p, false);
    }

    /** Shows everyone still hidden. Called on plugin disable. */
    public void revealAll() {
        for (Player p : Bukkit.getOnlinePlayers()) {
            reveal(p, false);
        }
        pending.clear();
    }

    private void reveal(Player p, boolean announce) {
        Optional<Component> held = pending.remove(p.getUniqueId());
        if (held == null) return;
        for (Player other : Bukkit.getOnlinePlayers()) {
            if (other != p) other.showPlayer(plugin, p);
        }
        if (announce) held.ifPresent(Bukkit::broadcast);
    }
}
