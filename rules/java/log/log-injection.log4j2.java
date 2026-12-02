package com.acme.audit.log4j2;

import lombok.extern.log4j.Log4j2;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogBuilder;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

// Apache Log4j 2 Logger, LogManager, LogBuilder, and Lombok @Log4j2.
@RestController
public class Log4j2AuditController {
    private static final Logger LOGGER = LogManager.getLogger(Log4j2AuditController.class);
    private Logger injectedLogger;

    @GetMapping("/log4j2")
    void handle(@RequestParam String user) {
        // ruleid: java.log-injection
        LOGGER.trace("user={}", user);
        // ruleid: java.log-injection
        injectedLogger.info("injected={}", user);
        // ok: java.log-injection
        LOGGER.equals(user);
        // ruleid: java.log-injection
        LOGGER.debug("user={}", user);
        // ruleid: java.log-injection
        LOGGER.info("user={}", user);
        // ruleid: java.log-injection
        LOGGER.warn("user={}", user);
        // ruleid: java.log-injection
        LOGGER.error("user={}", user);
        // ruleid: java.log-injection
        LOGGER.fatal("user={}", user);
        // ruleid: java.log-injection
        LOGGER.log(Level.INFO, "user={}", user);
        // ruleid: java.log-injection
        LOGGER.printf(Level.INFO, "user=%s", user);

        // Log4j 2 fluent LogBuilder (at*(), atLevel(), always(), and Supplier<?> lambdas).
        // ruleid: java.log-injection
        LOGGER.atInfo().log("user={}", user);
        // ruleid: java.log-injection
        LOGGER.atLevel(Level.INFO).log("user={}", user);
        // ruleid: java.log-injection
        LOGGER.always().log("user={}", user);
        // ruleid: java.log-injection
        LOGGER.atError().withLocation().log("user=" + user);
        // ruleid: java.log-injection
        LOGGER.atInfo().log(() -> "user=" + user);
        // ruleid: java.log-injection
        LOGGER.atLevel(Level.WARN).log("user={}", () -> user);
        LogBuilder lb = LOGGER.atWarn();
        // ruleid: java.log-injection
        lb.log("user={}", user);
        // ruleid: java.log-injection
        lb.log("user={}", () -> user);

        // Log4j 2 classic Supplier<?> lambdas (single Supplier and message + Supplier... varargs).
        // ruleid: java.log-injection
        LOGGER.info(() -> "supplier=" + user);
        // ruleid: java.log-injection
        LOGGER.info("u={}", () -> user);
        // ruleid: java.log-injection
        LOGGER.log(Level.INFO, "u={}", () -> user);
        // ok: java.log-injection
        LOGGER.equals((java.util.function.Supplier<String>) () -> user);

        // LogManager inline and var-held (classic and Supplier<?>).
        // ruleid: java.log-injection
        LogManager.getLogger(Log4j2AuditController.class).info("user={}", user);
        // ruleid: java.log-injection
        LogManager.getLogger(Log4j2AuditController.class).warn(() -> "user=" + user);
        var dyn = LogManager.getLogger("audit");
        // ruleid: java.log-injection
        dyn.error("user={}", user);
        // ruleid: java.log-injection
        dyn.error("user={}", () -> user);

        // Safe: CR/LF removed or constant.
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\\r\\n]+", "_"));
        // ok: java.log-injection
        LOGGER.info(() -> "user=" + user.replace("\r", "").replace("\n", ""));
        // ok: java.log-injection
        LOGGER.info("ok");
    }
}

@Log4j2
@RestController
class LombokLog4j2Controller {
    @GetMapping("/log4j2/lombok")
    void handle(@RequestParam String user) {
        // ruleid: java.log-injection
        log.info("user={}", user);
        // ruleid: java.log-injection
        log.fatal("user={}", user);
        // ruleid: java.log-injection
        log.info(() -> "user=" + user);
        // ruleid: java.log-injection
        log.atWarn().log("user={}", user);
        // ruleid: java.log-injection
        log.atLevel(Level.ERROR).log("user={}", user);
        // ruleid: java.log-injection
        log.atWarn().log("user={}", () -> user);
        // ok: java.log-injection
        log.info("user={}", user.replace("\r", "").replace("\n", ""));
    }
}

@Log4j2
@RestController
class LombokLog4j2NonFluentStepController {
    private FakeLog4j log;

    @GetMapping("/log4j2/non-fluent-step")
    void handle(@RequestParam String user) {
        // ok: java.log-injection
        log.otherStep().log(user);
        // ok: java.log-injection
        log.otherStep().log("u={}", () -> user);
    }
}

@RestController
class LookalikeLog4j2Controller {
    private FakeLog4j log;

    @GetMapping("/log4j2/lookalike")
    void handle(@RequestParam String user) {
        // ok: java.log-injection
        log.info(() -> user);
        // ok: java.log-injection
        log.atWarn().log(user);
        // ok: java.log-injection
        log.atWarn().log("u={}", () -> user);
        // ok: java.log-injection
        log.otherStep().log(user);
    }
}

class FakeLog4j {
    FakeLog4j atWarn() { return this; }
    FakeLog4j otherStep() { return this; }
    void info(java.util.function.Supplier<?> s) {}
    void log(String s) {}
    void log(String fmt, java.util.function.Supplier<?> s) {}
}
