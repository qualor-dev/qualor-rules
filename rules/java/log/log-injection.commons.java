package com.acme.audit.jcl;

import lombok.extern.apachecommons.CommonsLog;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

// Apache Commons Logging Log, LogFactory, and Lombok @CommonsLog.
@RestController
public class CommonsLogAuditController {
    private static final Log LOGGER = LogFactory.getLog(CommonsLogAuditController.class);
    private Log injectedLogger;

    @GetMapping("/jcl")
    void handle(@RequestParam String user) {
        // ruleid: java.log-injection
        LOGGER.trace("user=" + user);
        // ruleid: java.log-injection
        injectedLogger.info("injected=" + user);
        // ok: java.log-injection
        LOGGER.equals(user);
        // ruleid: java.log-injection
        LOGGER.debug("user=" + user);
        // ruleid: java.log-injection
        LOGGER.info("user=" + user);
        // ruleid: java.log-injection
        LOGGER.warn("user=" + user);
        // ruleid: java.log-injection
        LOGGER.error("user=" + user);
        // ruleid: java.log-injection
        LOGGER.fatal("user=" + user);

        // LogFactory inline and var-held.
        // ruleid: java.log-injection
        LogFactory.getLog(CommonsLogAuditController.class).info("user=" + user);
        var dyn = LogFactory.getLog("audit");
        // ruleid: java.log-injection
        dyn.warn("user=" + user);

        // Safe: CR/LF removed or constant.
        // ok: java.log-injection
        LOGGER.info("user=" + user.replace("\r", "").replace("\n", ""));
        // ok: java.log-injection
        LOGGER.info("started");
    }
}

@CommonsLog
@RestController
class LombokCommonsLogController {
    @GetMapping("/jcl/lombok")
    void handle(@RequestParam String user) {
        // ruleid: java.log-injection
        log.error("user=" + user);
        // ok: java.log-injection
        log.info("user=" + user.replaceAll("[\\r\\n]+", "_"));
    }
}
