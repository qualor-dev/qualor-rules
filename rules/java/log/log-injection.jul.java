package com.acme.audit.jul;

import java.util.logging.Level;
import java.util.logging.Logger;
import lombok.extern.java.Log;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

// java.util.logging.Logger and Lombok @Log.
@RestController
public class JulAuditController {
    private static final Logger LOGGER = Logger.getLogger(JulAuditController.class.getName());
    private Logger injectedLogger;

    @GetMapping("/jul")
    void handle(@RequestParam String user) {
        // ruleid: java.log-injection
        LOGGER.severe("user=" + user);
        // ruleid: java.log-injection
        injectedLogger.info("injected=" + user);
        // ok: java.log-injection
        LOGGER.equals(user);
        // ruleid: java.log-injection
        LOGGER.warning("user=" + user);
        // ruleid: java.log-injection
        LOGGER.info("user=" + user);
        // ruleid: java.log-injection
        LOGGER.config("user=" + user);
        // ruleid: java.log-injection
        LOGGER.fine("user=" + user);
        // ruleid: java.log-injection
        LOGGER.finer("user=" + user);
        // ruleid: java.log-injection
        LOGGER.finest("user=" + user);
        // ruleid: java.log-injection
        LOGGER.info(() -> "user=" + user);
        // ruleid: java.log-injection
        LOGGER.log(Level.INFO, () -> "user=" + user);
        // ruleid: java.log-injection
        LOGGER.log(Level.WARNING, new IllegalArgumentException("bad"), () -> "user=" + user);
        // ruleid: java.log-injection
        LOGGER.logp(Level.WARNING, "JulAuditController", "handle", () -> "user=" + user);
        // ok: java.log-injection
        LOGGER.equals((java.util.function.Supplier<String>) () -> user);
        // ruleid: java.log-injection
        LOGGER.log(Level.INFO, "user={0}", user);
        // ruleid: java.log-injection
        LOGGER.logp(Level.WARNING, "JulAuditController", "handle", "user=" + user);
        // ruleid: java.log-injection
        LOGGER.logrb(Level.SEVERE, "JulAuditController", "handle", "messages", "user={0}", user);

        // Logger.getLogger / getGlobal inline and var-held (classic and Supplier<String>).
        // ruleid: java.log-injection
        Logger.getLogger("audit").info("user=" + user);
        // ruleid: java.log-injection
        Logger.getLogger("audit").info(() -> "user=" + user);
        // ruleid: java.log-injection
        Logger.getGlobal().warning("user=" + user);
        // ruleid: java.log-injection
        Logger.getGlobal().warning(() -> "user=" + user);
        var dyn = Logger.getLogger("audit");
        // ruleid: java.log-injection
        dyn.severe("user=" + user);
        // ruleid: java.log-injection
        dyn.severe(() -> "user=" + user);
        // ok: java.log-injection
        dyn.equals((java.util.function.Supplier<String>) () -> user);

        // Safe: CR/LF removed or constant.
        // ok: java.log-injection
        LOGGER.info("user=" + user.replace("\r", "").replace("\n", ""));
        // ok: java.log-injection
        LOGGER.info("ready");
    }
}

@Log
@RestController
class LombokJulController {
    @GetMapping("/jul/lombok")
    void handle(@RequestParam String user) {
        // ruleid: java.log-injection
        log.warning("user=" + user);
        // ruleid: java.log-injection
        log.warning(() -> "user=" + user);
        // ruleid: java.log-injection
        log.log(Level.INFO, "user={0}", user);
        // ok: java.log-injection
        log.info("user=" + user.replaceAll("[\\r\\n]+", "_"));
    }
}

@RestController
class LookalikeJulController {
    private FakeJul log;

    @GetMapping("/jul/lookalike")
    void handle(@RequestParam String user) {
        // ok: java.log-injection
        log.warning(() -> "user=" + user);
    }

    static class FakeJul {
        void warning(java.util.function.Supplier<String> s) {}
    }
}
