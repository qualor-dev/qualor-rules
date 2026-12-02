package com.acme.audit.lombok;

import lombok.extern.java.Log;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

// Standalone Lombok @Log file with no java.util.logging.* import.
@Log
@RestController
public class StandaloneLombokJulController {
    @GetMapping("/lombok-jul")
    void handle(@RequestParam String user) {
        // ruleid: java.log-injection
        log.info("user=" + user);
        // ruleid: java.log-injection
        log.warning("user=" + user);
        // ruleid: java.log-injection
        log.severe(() -> "user=" + user);
        // ok: java.log-injection
        log.info("user=" + user.replace("\r", "").replace("\n", ""));
        // ok: java.log-injection
        log.info("ready");
    }
}
