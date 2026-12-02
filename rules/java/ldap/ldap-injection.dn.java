package com.acme.directory.dn;

import static org.springframework.ldap.query.LdapQueryBuilder.query;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Hashtable;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.Name;
import javax.naming.NamingException;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.ModificationItem;
import javax.naming.directory.SearchControls;
import javax.naming.event.EventDirContext;
import javax.naming.ldap.InitialLdapContext;
import javax.naming.ldap.LdapContext;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import org.owasp.esapi.ESAPI;
import org.owasp.esapi.Encoder;
import org.springframework.ldap.core.AttributesMapper;
import org.springframework.ldap.core.ContextSource;
import org.springframework.ldap.core.DirContextAdapter;
import org.springframework.ldap.core.DirContextOperations;
import org.springframework.ldap.core.LdapClient;
import org.springframework.ldap.core.LdapOperations;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.filter.EqualsFilter;
import org.springframework.ldap.filter.GreaterThanOrEqualsFilter;
import org.springframework.ldap.filter.LessThanOrEqualsFilter;
import org.springframework.ldap.filter.LikeFilter;
import org.springframework.ldap.filter.ProximityFilter;
import org.springframework.ldap.filter.WhitespaceWildcardsFilter;
import org.springframework.ldap.query.LdapQuery;
import org.springframework.ldap.query.LdapQueryBuilder;
import org.springframework.ldap.support.LdapEncoder;
import org.springframework.ldap.support.LdapNameBuilder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

// Servlet: JNDI Distinguished Name (DN) injection sinks, safe DN escapers, and strict separation
// between RFC 4514 DN escaping and RFC 4515 filter escaping.
class DnServlet extends HttpServlet {
    private static final String BASE = "ou=people,dc=example,dc=com";
    private static final Map<String, String> BASES = Map.of("eng", "ou=eng,dc=example,dc=com", "ops", "ou=ops,dc=example,dc=com");
    private Context namingCtx;
    private InitialContext initialCtx;
    private DirContext dirCtx;
    private InitialDirContext initialDirCtx;
    private LdapContext ldapCtx;
    private InitialLdapContext initialLdapCtx;
    private EventDirContext eventCtx;
    private ContextSource contextSource;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            String uid = request.getParameter("uid");
            String ou = request.getParameter("ou");
            String newUid = request.getParameter("newUid");
            String dn = "uid=" + uid + "," + BASE;
            String newDn = "uid=" + newUid + "," + BASE;
            SearchControls controls = new SearchControls();
            ModificationItem[] mods = new ModificationItem[0];

            // JNDI search base DN (arg 0) across Context/DirContext/LdapContext types.
            // ruleid: java.ldap-injection
            dirCtx.search("ou=" + ou + ",dc=example,dc=com", "(objectClass=person)", controls);
            // ruleid: java.ldap-injection
            initialDirCtx.search(dn, "(objectClass=*)", controls);
            // ruleid: java.ldap-injection
            ldapCtx.search(dn, "(objectClass=*)", controls);
            // ruleid: java.ldap-injection
            initialLdapCtx.search(dn, "(objectClass=*)", controls);
            // ruleid: java.ldap-injection
            eventCtx.search(dn, "(objectClass=*)", controls);
            var fromSource = contextSource.getReadOnlyContext();
            // ruleid: java.ldap-injection
            fromSource.search(dn, "(objectClass=*)", controls);
            // ruleid: java.ldap-injection
            fromSource.lookup(dn);

            // JNDI DN operations: lookup, lookupLink, bind, rebind, unbind, rename (both args),
            // getAttributes, modifyAttributes, list, listBindings, createSubcontext, destroySubcontext.
            // ruleid: java.ldap-injection
            namingCtx.lookup(dn);
            // ruleid: java.ldap-injection
            initialCtx.lookupLink(dn);
            // ruleid: java.ldap-injection
            dirCtx.bind(dn, null, new BasicAttributes());
            // ruleid: java.ldap-injection
            dirCtx.rebind(dn, null, new BasicAttributes());
            // ruleid: java.ldap-injection
            dirCtx.unbind(dn);
            // ruleid: java.ldap-injection
            dirCtx.rename(dn, "uid=fixed," + BASE);
            // ruleid: java.ldap-injection
            dirCtx.rename("uid=fixed," + BASE, newDn);
            // ruleid: java.ldap-injection
            dirCtx.getAttributes(dn);
            // ruleid: java.ldap-injection
            dirCtx.getAttributes(dn, new String[] { "cn" });
            // ruleid: java.ldap-injection
            dirCtx.modifyAttributes(dn, mods);
            // ruleid: java.ldap-injection
            dirCtx.list(dn);
            // ruleid: java.ldap-injection
            dirCtx.listBindings(dn);
            // ruleid: java.ldap-injection
            dirCtx.createSubcontext(dn, new BasicAttributes());
            // ruleid: java.ldap-injection
            dirCtx.destroySubcontext(dn);
            // ruleid: java.ldap-injection
            new InitialDirContext(new Hashtable<>()).lookup(dn);

            // javax.naming.ldap.LdapName(String) constructor parses a raw DN string.
            // ruleid: java.ldap-injection
            LdapName rawName = new LdapName("uid=" + uid + "," + BASE);

            // Safe: DN sanitizers (LdapEncoder.nameEncode, Rdn.escapeValue, ESAPI encodeForDN,
            // LdapName(List<Rdn>) with Rdn("const", x), allow-list, Integer.parseInt, constants).
            String safeDnName = "uid=" + LdapEncoder.nameEncode(uid) + "," + BASE;
            String safeDnRdn = "uid=" + Rdn.escapeValue(uid) + "," + BASE;
            String safeDnEsapi = "uid=" + ESAPI.encoder().encodeForDN(uid) + "," + BASE;
            Encoder encoder = ESAPI.encoder();
            String safeDnEncVar = "uid=" + encoder.encodeForDN(uid) + "," + BASE;
            // ok: java.ldap-injection
            dirCtx.lookup(safeDnName);
            // ok: java.ldap-injection
            dirCtx.lookup(LdapEncoder.nameEncode(uid));
            // ok: java.ldap-injection
            dirCtx.unbind(LdapEncoder.nameEncode(uid));
            // ok: java.ldap-injection
            dirCtx.list(LdapEncoder.nameEncode(ou));
            // ok: java.ldap-injection
            dirCtx.bind(LdapEncoder.nameEncode(uid), null, new BasicAttributes());
            // ok: java.ldap-injection
            dirCtx.lookup(safeDnRdn);
            // ok: java.ldap-injection
            dirCtx.lookup(Rdn.escapeValue(uid));
            // ok: java.ldap-injection
            dirCtx.lookup(Rdn.escapeValue(uid).toString());
            // ok: java.ldap-injection
            dirCtx.lookup(safeDnEsapi);
            // ok: java.ldap-injection
            dirCtx.lookup(ESAPI.encoder().encodeForDN(uid));
            // ok: java.ldap-injection
            dirCtx.lookup(safeDnEncVar);
            // ok: java.ldap-injection
            dirCtx.lookup(encoder.encodeForDN(uid));
            // Direct LdapNameBuilder...build() and builder.build() passed to JNDI DN sinks:
            // ok: java.ldap-injection
            dirCtx.lookup(LdapNameBuilder.newInstance("dc=example,dc=com").add("uid", uid).build());
            // ok: java.ldap-injection
            dirCtx.unbind(LdapNameBuilder.newInstance("dc=example,dc=com").add("uid", uid).build());
            // ok: java.ldap-injection
            dirCtx.list(LdapNameBuilder.newInstance("dc=example,dc=com").add("ou", ou).build());
            // ok: java.ldap-injection
            dirCtx.bind(LdapNameBuilder.newInstance("dc=example,dc=com").add("uid", uid).build(), null, new BasicAttributes());
            // ok: java.ldap-injection
            dirCtx.search(LdapNameBuilder.newInstance("dc=example,dc=com").add("ou", ou).build(), "(objectClass=person)", controls);
            LdapNameBuilder typedDnNb = LdapNameBuilder.newInstance("dc=example,dc=com");
            typedDnNb.add("uid", uid);
            // ok: java.ldap-injection
            dirCtx.lookup(typedDnNb.build());
            var varDnNb = LdapNameBuilder.newInstance("dc=example,dc=com");
            varDnNb.add("uid", uid);
            // ok: java.ldap-injection
            dirCtx.unbind(varDnNb.build());
            // Direct DN escapers and builders in rename (both arg 0 and arg 1):
            // ok: java.ldap-injection
            dirCtx.rename(LdapEncoder.nameEncode(uid), "uid=fixed," + BASE);
            // ok: java.ldap-injection
            dirCtx.rename("uid=fixed," + BASE, LdapEncoder.nameEncode(newUid));
            // ok: java.ldap-injection
            dirCtx.rename("uid=fixed," + BASE, Rdn.escapeValue(newUid));
            // ok: java.ldap-injection
            dirCtx.rename("uid=fixed," + BASE, ESAPI.encoder().encodeForDN(newUid));
            // ok: java.ldap-injection
            dirCtx.rename("uid=fixed," + BASE, encoder.encodeForDN(newUid));
            // ok: java.ldap-injection
            dirCtx.rename("uid=fixed," + BASE, LdapNameBuilder.newInstance("dc=example,dc=com").add("uid", newUid).build());
            // ok: java.ldap-injection
            dirCtx.rename("uid=fixed," + BASE, typedDnNb.build());
            // ok: java.ldap-injection
            dirCtx.rename("uid=fixed," + BASE, varDnNb.build());
            // rename with one escaped arg and one raw arg MUST STILL FIRE on the raw arg:
            // ruleid: java.ldap-injection
            dirCtx.rename(LdapEncoder.nameEncode(uid), newDn);
            // ruleid: java.ldap-injection
            dirCtx.rename(dn, LdapEncoder.nameEncode(newUid));
            // Direct filter escapers passed to JNDI search:
            // ok: java.ldap-injection
            dirCtx.search(BASE, LdapEncoder.filterEncode(uid), controls);
            // ok: java.ldap-injection
            dirCtx.search(BASE, ESAPI.encoder().encodeForLDAP(uid), controls);
            // ok: java.ldap-injection
            dirCtx.search(BASE, encoder.encodeForLDAP(uid), controls);
            // ok: java.ldap-injection
            dirCtx.search("ou=" + LdapEncoder.nameEncode(ou) + ",dc=example,dc=com", "(uid=" + LdapEncoder.filterEncode(uid) + ")", controls);
            // ok: java.ldap-injection
            dirCtx.search(BASES.get(ou), "(objectClass=person)", controls);
            // ok: java.ldap-injection
            dirCtx.lookup("uid=" + Integer.parseInt(request.getParameter("id")) + "," + BASE);
            // ok: java.ldap-injection
            dirCtx.lookup("uid=alice," + BASE);
            // Direct DN escapers passed to new LdapName(String):
            // ok: java.ldap-injection
            new LdapName(LdapEncoder.nameEncode(uid));
            // ok: java.ldap-injection
            new LdapName(Rdn.escapeValue(uid));
            // ok: java.ldap-injection
            new LdapName(ESAPI.encoder().encodeForDN(uid));
            // ok: java.ldap-injection
            new LdapName(encoder.encodeForDN(uid));
            // ok: java.ldap-injection
            LdapName safeFromRdns = new LdapName(List.of(new Rdn("uid", uid)));
            // ok: java.ldap-injection
            dirCtx.lookup(safeFromRdns);
            // List<Rdn> and List/Collection subtypes & factories take parsed Rdn objects, not raw DN text.
            List<Rdn> parsedRdns = com.acme.other.RdnHelper.fromUid(uid);
            // ok: java.ldap-injection
            new LdapName(parsedRdns);
            ArrayList<Rdn> arrayRdns = com.acme.other.RdnHelper.arrayFromUid(uid);
            // ok: java.ldap-injection
            new LdapName(arrayRdns);
            LinkedList<Rdn> linkedRdns = com.acme.other.RdnHelper.linkedFromUid(uid);
            // ok: java.ldap-injection
            new LdapName(linkedRdns);
            Collection<Rdn> collRdns = com.acme.other.RdnHelper.collFromUid(uid);
            // ok: java.ldap-injection
            new LdapName(collRdns);
            // ok: java.ldap-injection
            new LdapName(new ArrayList<>(collRdns));
            // ok: java.ldap-injection
            new LdapName(new LinkedList<>(collRdns));
            Rdn externalRdn = com.acme.other.RdnHelper.oneFromUid(uid);
            // ok: java.ldap-injection
            new LdapName(List.of(externalRdn));
            // ok: java.ldap-injection
            new LdapName(Arrays.asList(externalRdn));
            // ok: java.ldap-injection
            new LdapName(Collections.singletonList(externalRdn));
            // Unrelated .build() MUST NOT be treated as LdapNameBuilder.build() (both stored and direct)!
            String unrelatedBuilt = com.acme.other.CustomDnBuilder.of(uid).build();
            // ruleid: java.ldap-injection
            dirCtx.lookup(unrelatedBuilt);
            com.acme.other.CustomDnBuilder customBuilder = com.acme.other.CustomDnBuilder.of(uid);
            // ruleid: java.ldap-injection
            dirCtx.lookup(customBuilder.build());
            // ruleid: java.ldap-injection
            dirCtx.rename("uid=fixed," + BASE, customBuilder.build());
            // Tainted base or raw add() inside direct LdapNameBuilder...build() passed to lookup MUST STILL FIRE!
            // ruleid: java.ldap-injection
            dirCtx.lookup(LdapNameBuilder.newInstance("ou=" + ou + "," + BASE).add("uid", uid).build());
            // ruleid: java.ldap-injection
            dirCtx.lookup(LdapNameBuilder.newInstance(BASE).add("ou=" + ou).build());
            // Constant DN with tainted attribute value in bind/modifyAttributes is safe.
            // ok: java.ldap-injection
            dirCtx.bind("uid=fixed," + BASE, uid, new BasicAttributes("cn", uid));

            // CRITICAL: strict separation between Filter sanitizers and DN sanitizers!
            // Filter encoders MUST NOT clear DN sinks:
            // ruleid: java.ldap-injection
            dirCtx.lookup("uid=" + LdapEncoder.filterEncode(uid) + "," + BASE);
            // ruleid: java.ldap-injection
            dirCtx.lookup(LdapEncoder.filterEncode(uid));
            // ruleid: java.ldap-injection
            dirCtx.lookup("uid=" + ESAPI.encoder().encodeForLDAP(uid) + "," + BASE);
            // ruleid: java.ldap-injection
            dirCtx.lookup("uid=" + encoder.encodeForLDAP(uid) + "," + BASE);
            // ruleid: java.ldap-injection
            dirCtx.search("ou=" + LdapEncoder.filterEncode(ou) + ",dc=example,dc=com", "(uid=" + LdapEncoder.filterEncode(uid) + ")", controls);
            // ruleid: java.ldap-injection
            dirCtx.lookup(new EqualsFilter("uid", uid).encode());
            // ruleid: java.ldap-injection
            new LdapName("uid=" + LdapEncoder.filterEncode(uid) + "," + BASE);

            // DN encoders MUST NOT clear Filter sinks:
            // ruleid: java.ldap-injection
            dirCtx.search(BASE, "(uid=" + LdapEncoder.nameEncode(uid) + ")", controls);
            // ruleid: java.ldap-injection
            dirCtx.search(BASE, LdapEncoder.nameEncode(uid), controls);
            // ruleid: java.ldap-injection
            dirCtx.search(BASE, "(uid=" + Rdn.escapeValue(uid) + ")", controls);
            // ruleid: java.ldap-injection
            dirCtx.search(BASE, "(uid=" + ESAPI.encoder().encodeForDN(uid) + ")", controls);
            // ruleid: java.ldap-injection
            dirCtx.search(BASE, "(uid=" + encoder.encodeForDN(uid) + ")", controls);
            // ruleid: java.ldap-injection
            dirCtx.search("ou=" + LdapEncoder.nameEncode(ou) + ",dc=example,dc=com", "(uid=" + LdapEncoder.nameEncode(uid) + ")", controls);

            // Mixing a filter-encoded value and a DN-encoded value in either sink MUST still fire!
            // ruleid: java.ldap-injection
            dirCtx.search(BASE, "(&(uid=" + LdapEncoder.filterEncode(uid) + ")(ou=" + LdapEncoder.nameEncode(ou) + "))", controls);
            // ruleid: java.ldap-injection
            dirCtx.lookup("uid=" + LdapEncoder.nameEncode(uid) + ",ou=" + LdapEncoder.filterEncode(ou) + ",dc=example,dc=com");

            // Exact sanitizers: nested sinks inside sanitizer arguments MUST NOT be suppressed
            // (both standalone and when the escaper result is passed directly to an outer sink)!
            LdapEncoder.filterEncode(((java.util.function.Supplier<String>) () -> {
                try {
                    // ruleid: java.ldap-injection
                    dirCtx.search(BASE, "(uid=" + uid + ")", controls);
                } catch (NamingException ignored) { }
                return uid;
            }).get());
            dirCtx.lookup(LdapEncoder.nameEncode(((java.util.function.Supplier<String>) () -> {
                try {
                    // ruleid: java.ldap-injection
                    dirCtx.lookup("uid=" + uid + "," + BASE);
                } catch (NamingException ignored) { }
                return uid;
            }).get()));

            // Known limit: mixing an escaped value and a raw value with the SAME escaper merges labels.
            // todoruleid: java.ldap-injection
            dirCtx.search(BASE, "(&(uid=" + LdapEncoder.filterEncode(uid) + ")(ou=" + ou + "))", controls);
            // todoruleid: java.ldap-injection
            dirCtx.lookup("uid=" + LdapEncoder.nameEncode(uid) + ",ou=" + ou + ",dc=example,dc=com");
        } catch (NamingException e) {
            throw new IOException(e);
        }
    }
}

// Spring MVC and Spring LDAP: LdapTemplate / LdapOperations DN arguments, LdapQueryBuilder.base,
// LdapNameBuilder, and non-LDAP look-alikes.
@RestController
class SpringLdapDnController {
    private static final AttributesMapper<String> CN = attrs -> (String) attrs.get("cn").get();
    private LdapTemplate ldapTemplate;
    private LdapOperations ldapOperations;
    private LdapClient ldapClient;
    private LdapNameBuilder injectedNameBuilder;
    private org.springframework.context.ApplicationContext appCtx;

    @GetMapping("/dn/{uid}")
    Object manage(@PathVariable String uid, @RequestParam String ou, @RequestParam String attr) {
        String dn = "uid=" + uid + ",ou=people";
        String newDn = "uid=" + ou + ",ou=people";
        ModificationItem[] mods = new ModificationItem[0];

        // LdapTemplate & LdapOperations DN sinks.
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=" + ou, "(objectClass=person)", CN);
        // ruleid: java.ldap-injection
        ldapOperations.searchForObject("ou=" + ou, "(objectClass=person)", ctx -> ctx);
        // ruleid: java.ldap-injection
        ldapTemplate.authenticate("ou=" + ou, "(objectClass=person)", "secret");
        // ruleid: java.ldap-injection
        ldapTemplate.lookup(dn);
        // ruleid: java.ldap-injection
        ldapTemplate.lookup(dn, CN);
        // ruleid: java.ldap-injection
        ldapOperations.lookupContext(dn);
        Name taintedDnObj = com.acme.other.DnParser.parse(dn);
        // ruleid: java.ldap-injection
        ldapTemplate.findByDn(taintedDnObj, Object.class);
        // ruleid: java.ldap-injection
        ldapTemplate.bind(dn, null, new BasicAttributes());
        // ruleid: java.ldap-injection
        ldapTemplate.rebind(dn, null, new BasicAttributes());
        // ruleid: java.ldap-injection
        ldapTemplate.unbind(dn);
        // ruleid: java.ldap-injection
        ldapTemplate.rename(dn, "uid=fixed,ou=people");
        // ruleid: java.ldap-injection
        ldapTemplate.rename("uid=fixed,ou=people", newDn);
        // ruleid: java.ldap-injection
        ldapTemplate.modifyAttributes(dn, mods);
        // ruleid: java.ldap-injection
        ldapTemplate.list("ou=" + ou);
        // ruleid: java.ldap-injection
        ldapTemplate.listBindings("ou=" + ou);

        // LdapQueryBuilder.base(dn) and LdapClient query lambda base(dn).
        // ruleid: java.ldap-injection
        ldapTemplate.search(query().base("ou=" + ou).where("uid").is(uid), CN);
        LdapQueryBuilder qb = LdapQueryBuilder.query();
        // ruleid: java.ldap-injection
        qb.base("ou=" + ou);
        // ruleid: java.ldap-injection
        ldapClient.search().query(q -> q.base("ou=" + ou).where("uid").is(uid)).toList(CN);

        // LdapNameBuilder: unsafe raw DN in newInstance(raw), 1-arg add(raw), or tainted key in add(key, val).
        // ruleid: java.ldap-injection
        LdapNameBuilder.newInstance("ou=" + ou + ",dc=example,dc=com").add("uid", "bob").build();
        // ruleid: java.ldap-injection
        LdapNameBuilder.newInstance("dc=example,dc=com").add("ou=" + ou).build();
        // ruleid: java.ldap-injection
        LdapNameBuilder.newInstance("dc=example,dc=com").add(attr, "bob").build();
        LdapNameBuilder multiBad = LdapNameBuilder.newInstance("dc=example,dc=com");
        // ruleid: java.ldap-injection
        multiBad.add("ou=" + ou);
        // ruleid: java.ldap-injection
        multiBad.add(attr, "bob");
        // ruleid: java.ldap-injection
        injectedNameBuilder.add("ou=" + ou);
        // ruleid: java.ldap-injection
        injectedNameBuilder.add(attr, "bob");
        var varBadNb = LdapNameBuilder.newInstance("dc=example,dc=com");
        // ruleid: java.ldap-injection
        varBadNb.add("ou=" + ou);
        // ruleid: java.ldap-injection
        varBadNb.add(attr, "fixed");
        // Unrelated .add(...) on a List MUST NOT fire as LdapNameBuilder.add(...)!
        List<String> plainList = new ArrayList<>();
        // ok: java.ldap-injection
        plainList.add(uid);

        // Safe: LdapNameBuilder.newInstance("const").add("const", x).build() (chained, multi-statement, and direct).
        Name safeBuilt = LdapNameBuilder.newInstance("dc=example,dc=com").add("ou", "people").add("uid", uid).build();
        // ok: java.ldap-injection
        ldapTemplate.lookup(safeBuilt);
        // ok: java.ldap-injection
        ldapTemplate.lookup(LdapNameBuilder.newInstance("dc=example,dc=com").add("uid", uid).build());
        // ok: java.ldap-injection
        ldapTemplate.unbind(LdapNameBuilder.newInstance("dc=example,dc=com").add("uid", uid).build());
        // ok: java.ldap-injection
        ldapTemplate.findByDn(safeBuilt, Object.class);
        // ok: java.ldap-injection
        ldapTemplate.findByDn(LdapNameBuilder.newInstance("dc=example,dc=com").add("uid", uid).build(), Object.class);
        // ok: java.ldap-injection
        ldapTemplate.search(LdapNameBuilder.newInstance("dc=example,dc=com").add("ou", ou).build(), "(objectClass=person)", CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().base(safeBuilt).where("uid").is(uid), CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().base(LdapNameBuilder.newInstance("dc=example,dc=com").add("ou", ou).build()).where("uid").is(uid), CN);
        // ok: java.ldap-injection
        ldapClient.search().query(q -> q.base(LdapNameBuilder.newInstance("dc=example,dc=com").add("ou", ou).build()).where("uid").is(uid)).toList(CN);
        // ok: java.ldap-injection
        ldapClient.search().query(q -> q.base(LdapEncoder.nameEncode(ou)).where("uid").is(uid)).toList(CN);
        injectedNameBuilder.add("uid", uid);
        Name safeTypedName = injectedNameBuilder.build();
        // ok: java.ldap-injection
        ldapTemplate.lookup(safeTypedName);
        // ok: java.ldap-injection
        ldapTemplate.findByDn(injectedNameBuilder.build(), Object.class);
        // ok: java.ldap-injection
        ldapTemplate.rename("uid=fixed,ou=people", injectedNameBuilder.build());
        var safeVarBuilder = LdapNameBuilder.newInstance("dc=example,dc=com");
        safeVarBuilder.add("uid", uid);
        Name safeVarName = safeVarBuilder.build();
        // ok: java.ldap-injection
        ldapTemplate.lookup(safeVarName);
        // ok: java.ldap-injection
        ldapTemplate.unbind(safeVarBuilder.build());
        // ok: java.ldap-injection
        ldapTemplate.findByDn(safeVarBuilder.build(), Object.class);
        // ok: java.ldap-injection
        ldapTemplate.lookup(LdapEncoder.nameEncode(uid));
        // ok: java.ldap-injection
        ldapTemplate.lookup(Rdn.escapeValue(uid));
        // ok: java.ldap-injection
        ldapTemplate.lookup(ESAPI.encoder().encodeForDN(uid));
        Encoder springEnc = ESAPI.encoder();
        // ok: java.ldap-injection
        ldapTemplate.lookup(springEnc.encodeForDN(uid));
        // Direct filter escapers on LdapTemplate, LdapQueryBuilder.filter, and HardcodedFilter:
        // ok: java.ldap-injection
        ldapTemplate.search("ou=people", LdapEncoder.filterEncode(uid), CN);
        // ok: java.ldap-injection
        ldapTemplate.search("ou=people", ESAPI.encoder().encodeForLDAP(uid), CN);
        // ok: java.ldap-injection
        ldapTemplate.search("ou=people", springEnc.encodeForLDAP(uid), CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().filter(LdapEncoder.filterEncode(uid)), CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().filter(ESAPI.encoder().encodeForLDAP(uid)), CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().filter(springEnc.encodeForLDAP(uid)), CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().filter(new EqualsFilter("uid", uid)), CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().filter(new GreaterThanOrEqualsFilter("age", uid)), CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().filter(new LessThanOrEqualsFilter("age", uid)), CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().filter(new LikeFilter("cn", uid)), CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().filter(new WhitespaceWildcardsFilter("cn", uid)), CN);
        // ok: java.ldap-injection
        ldapTemplate.search(query().filter(new ProximityFilter("cn", uid)), CN);
        // ok: java.ldap-injection
        new org.springframework.ldap.filter.HardcodedFilter(LdapEncoder.filterEncode(uid));
        // ok: java.ldap-injection
        new org.springframework.ldap.filter.HardcodedFilter(ESAPI.encoder().encodeForLDAP(uid));
        // ok: java.ldap-injection
        new org.springframework.ldap.filter.HardcodedFilter(springEnc.encodeForLDAP(uid));
        // Unsafe call after safeVarBuilder MUST still fire (var builder exclusion stays scoped).
        com.acme.other.CustomDnBuilder springCustomNb = com.acme.other.CustomDnBuilder.of(uid);
        // ruleid: java.ldap-injection
        ldapTemplate.lookup(springCustomNb.build());
        // ruleid: java.ldap-injection
        ldapTemplate.rename("uid=fixed,ou=people", newDn);

        // Safe: LdapNameBuilder result passed to a FILTER sink MUST STILL FIRE (RFC 4514 != RFC 4515)!
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=people", "(member=" + safeBuilt + ")", CN);

        // Safe: constant base + where("uid").is(x) via LdapQueryBuilder / LdapQuery variable.
        // ok: java.ldap-injection
        ldapTemplate.search(query().base("ou=people").where("uid").is(uid), CN);
        // ok: java.ldap-injection
        ldapTemplate.searchForObject(query().where("uid").is(uid), ctx -> ctx);
        // ok: java.ldap-injection
        ldapTemplate.authenticate(query().where("uid").is(uid), "pw", (ctx, entry) -> entry);
        LdapQuery externalQuery = com.acme.other.QueryHelper.byUid(uid);
        // ok: java.ldap-injection
        ldapTemplate.search(externalQuery, CN);
        // ok: java.ldap-injection
        ldapTemplate.searchForObject(externalQuery, ctx -> ctx);
        // ok: java.ldap-injection
        ldapTemplate.authenticate(externalQuery, "pw", (ctx, entry) -> entry);
        var safeVarQuery = query().where("uid").is(uid);
        // ok: java.ldap-injection
        ldapTemplate.search(safeVarQuery, CN);
        // Safe: 1-arg DirContextOperations bind/rebind/modifyAttributes with tainted attribute values.
        DirContextOperations entry = new DirContextAdapter("uid=fixed,ou=people");
        entry.setAttributeValue("cn", uid);
        // ok: java.ldap-injection
        ldapTemplate.bind(entry);
        // ok: java.ldap-injection
        ldapTemplate.rebind(entry);
        // ok: java.ldap-injection
        ldapTemplate.modifyAttributes(entry);
        // Safe: LdapEncoder.nameEncode on LdapTemplate, and Spring LDAP filter classes in filters.
        // ok: java.ldap-injection
        ldapTemplate.lookup("uid=" + LdapEncoder.nameEncode(uid) + ",ou=people");
        // ok: java.ldap-injection
        ldapTemplate.search("ou=people", new GreaterThanOrEqualsFilter("age", uid).encode(), CN);
        // ok: java.ldap-injection
        ldapTemplate.search("ou=people", new LessThanOrEqualsFilter("age", uid).encode(), CN);
        // ok: java.ldap-injection
        ldapTemplate.search("ou=people", new LikeFilter("cn", uid).encode(), CN);
        // ok: java.ldap-injection
        ldapTemplate.search("ou=people", new WhitespaceWildcardsFilter("cn", uid).encode(), CN);
        // ok: java.ldap-injection
        ldapTemplate.search("ou=people", new ProximityFilter("cn", uid).encode(), CN);
        // Safe: Spring ApplicationContext is NOT JNDI Context!
        // ok: java.ldap-injection
        appCtx.getBean(uid);
        return null;
    }
}

// Jakarta REST: DN sink.
@Path("/dn")
class DnResource {
    private DirContext ctx;

    @GET
    public Object get(@QueryParam("ou") String ou) throws NamingException {
        // ruleid: java.ldap-injection
        return ctx.list("ou=" + ou + ",dc=example,dc=com");
    }
}
