package com.acme.deser;

import com.fasterxml.jackson.annotation.JsonSubTypes;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import com.fasterxml.jackson.databind.jsontype.PolymorphicTypeValidator;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.inspector.TagInspector;
import org.yaml.snakeyaml.inspector.UnTrustedTagInspector;
import org.yaml.snakeyaml.nodes.Tag;

public class PolymorphicConfig {

    // Jackson: deprecated enableDefaultTyping and enableDefaultTypingAsProperty accept any subtype.
    void jacksonEnableDefaultTyping(ObjectMapper mapper, JsonMapper jsonMapper) {
        // ruleid: java.jackson-default-typing
        mapper.enableDefaultTyping();
        // ruleid: java.jackson-default-typing
        mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL);
        // ruleid: java.jackson-default-typing
        mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.OBJECT_AND_NON_CONCRETE, JsonTypeInfo.As.PROPERTY);
        // ruleid: java.jackson-default-typing
        mapper.enableDefaultTypingAsProperty(ObjectMapper.DefaultTyping.NON_FINAL, "@class");
        // ruleid: java.jackson-default-typing
        new ObjectMapper().enableDefaultTyping();
        var created = new ObjectMapper();
        // ruleid: java.jackson-default-typing
        created.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL);
        // ruleid: java.jackson-default-typing
        jsonMapper.enableDefaultTyping();
        // ruleid: java.jackson-default-typing
        jsonMapper.enableDefaultTypingAsProperty(ObjectMapper.DefaultTyping.NON_FINAL, "@class");
    }

    // Jackson: activateDefaultTyping / polymorphicTypeValidator with LaissezFaireSubTypeValidator.
    void jacksonLaissezFaire(ObjectMapper mapper) {
        // ruleid: java.jackson-default-typing
        mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);
        // ruleid: java.jackson-default-typing
        mapper.activateDefaultTyping(
                LaissezFaireSubTypeValidator.instance,
                ObjectMapper.DefaultTyping.EVERYTHING,
                JsonTypeInfo.As.PROPERTY);
        // ruleid: java.jackson-default-typing
        mapper.activateDefaultTyping(new LaissezFaireSubTypeValidator(), ObjectMapper.DefaultTyping.NON_FINAL);
        // ruleid: java.jackson-default-typing
        mapper.activateDefaultTypingAsProperty(
                LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL, "@type");
        // ruleid: java.jackson-default-typing
        mapper.activateDefaultTypingAsProperty(
                new LaissezFaireSubTypeValidator(), ObjectMapper.DefaultTyping.NON_FINAL, "@type");
        // ruleid: java.jackson-default-typing
        mapper.setPolymorphicTypeValidator(LaissezFaireSubTypeValidator.instance);
        // ruleid: java.jackson-default-typing
        mapper.setPolymorphicTypeValidator(new LaissezFaireSubTypeValidator());

        PolymorphicTypeValidator ptv = LaissezFaireSubTypeValidator.instance;
        // ruleid: java.jackson-default-typing
        mapper.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL);
        // ruleid: java.jackson-default-typing
        mapper.activateDefaultTypingAsProperty(ptv, ObjectMapper.DefaultTyping.NON_FINAL, "@type");
        // ruleid: java.jackson-default-typing
        mapper.setPolymorphicTypeValidator(ptv);
        // ruleid: java.jackson-default-typing
        JsonMapper.builder().polymorphicTypeValidator(ptv).build();

        PolymorphicTypeValidator ptvNew = new LaissezFaireSubTypeValidator();
        // ruleid: java.jackson-default-typing
        mapper.activateDefaultTyping(ptvNew, ObjectMapper.DefaultTyping.NON_FINAL);

        // ruleid: java.jackson-default-typing
        JsonMapper.builder()
                .activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL)
                .build();
        // ruleid: java.jackson-default-typing
        JsonMapper.builder()
                .activateDefaultTypingAsProperty(
                        LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL, "@class")
                .build();
        // ruleid: java.jackson-default-typing
        JsonMapper.builder()
                .polymorphicTypeValidator(LaissezFaireSubTypeValidator.instance)
                .build();
        // ruleid: java.jackson-default-typing
        JsonMapper.builder()
                .polymorphicTypeValidator(new LaissezFaireSubTypeValidator())
                .build();
    }

    // Jackson: @JsonTypeInfo with CLASS or MINIMAL_CLASS resolves class names from the input.
    // ruleid: java.jackson-default-typing
    @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
    static class OpenEnvelope {
        public Object payload;
    }

    // ruleid: java.jackson-default-typing
    @JsonTypeInfo(use = JsonTypeInfo.Id.MINIMAL_CLASS, include = JsonTypeInfo.As.PROPERTY)
    static class MinimalEnvelope {
        public Object payload;
    }

    static class FieldEnvelope {
        // ruleid: java.jackson-default-typing
        @JsonTypeInfo(include = JsonTypeInfo.As.WRAPPER_OBJECT, use = JsonTypeInfo.Id.CLASS)
        public Object data;
    }

    // SnakeYAML 1.x zero-arg Constructor() (removed in 2.0) and 2.x allow-all TagInspector.
    void snakeYamlUnsafe(LoaderOptions options) {
        // ruleid: java.jackson-default-typing
        Yaml legacy = new Yaml(new Constructor());

        // ruleid: java.jackson-default-typing
        options.setTagInspector(tag -> true);
        options.setTagInspector((Tag tag) -> {
            // ruleid: java.jackson-default-typing
            return true;
        });
        options.setTagInspector(tag -> {
            System.out.println(tag);
            // ruleid: java.jackson-default-typing
            return true;
        });

        var localOpts = new LoaderOptions();
        // ruleid: java.jackson-default-typing
        localOpts.setTagInspector(t -> true);

        // ruleid: java.jackson-default-typing
        TagInspector allowAll = tag -> true;
        TagInspector allowAllBlock = tag -> {
            // ruleid: java.jackson-default-typing
            return true;
        };
        options.setTagInspector(allowAllBlock);
        options.setTagInspector(tag -> {
            if (tag != null) {
                System.out.println(tag);
            }
            // ruleid: java.jackson-default-typing
            return true;
        });

        options.setTagInspector(new TagInspector() {
            @Override
            public boolean isGlobalTagAllowed(Tag tag) {
                // ruleid: java.jackson-default-typing
                return true;
            }
        });
    }

    static class AllowAllInspector implements TagInspector {
        @Override
        public boolean isGlobalTagAllowed(Tag tag) {
            // ruleid: java.jackson-default-typing
            return true;
        }
    }

    // Safe Jackson configurations.
    void jacksonSafe(ObjectMapper mapper) {
        // ok: java.jackson-default-typing
        ObjectMapper plain = new ObjectMapper();
        // ok: java.jackson-default-typing
        JsonMapper built = JsonMapper.builder().build();
        // ok: java.jackson-default-typing
        mapper.deactivateDefaultTyping();

        PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
                .allowIfBaseType(Event.class)
                .allowIfSubType("com.acme.model.")
                .build();
        // ok: java.jackson-default-typing
        mapper.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL);
        // ok: java.jackson-default-typing
        mapper.activateDefaultTypingAsProperty(ptv, ObjectMapper.DefaultTyping.NON_FINAL, "@type");
        // ok: java.jackson-default-typing
        mapper.setPolymorphicTypeValidator(ptv);
        // ok: java.jackson-default-typing
        JsonMapper.builder()
                .activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL)
                .build();
        // ok: java.jackson-default-typing
        JsonMapper.builder().polymorphicTypeValidator(ptv).build();

        // Inspecting the configured validator is not configuring an unsafe one.
        // ok: java.jackson-default-typing
        boolean permissive = mapper.getPolymorphicTypeValidator() == LaissezFaireSubTypeValidator.instance;
    }

    // Safe @JsonTypeInfo: closed logical names with @JsonSubTypes, deduction, or none.
    // ok: java.jackson-default-typing
    @JsonTypeInfo(use = JsonTypeInfo.Id.NAME, include = JsonTypeInfo.As.PROPERTY, property = "type")
    @JsonSubTypes({@JsonSubTypes.Type(value = CreatedEvent.class, name = "created")})
    interface Event {}

    static class CreatedEvent implements Event {}

    // ok: java.jackson-default-typing
    @JsonTypeInfo(use = JsonTypeInfo.Id.DEDUCTION)
    interface DeducedEvent {}

    // ok: java.jackson-default-typing
    @JsonTypeInfo(use = JsonTypeInfo.Id.NONE)
    static class PlainRecord {}

    // Safe SnakeYAML configurations.
    void snakeYamlSafe(LoaderOptions options) {
        // Bare new Yaml() in SnakeYAML 2.0+ defaults LoaderOptions.tagInspector to UnTrustedTagInspector.
        // ok: java.jackson-default-typing
        Yaml defaultYaml = new Yaml();
        // ok: java.jackson-default-typing
        Yaml withOptions = new Yaml(new LoaderOptions());
        // ok: java.jackson-default-typing
        Yaml safeCtor = new Yaml(new SafeConstructor(new LoaderOptions()));
        // ok: java.jackson-default-typing
        Yaml rootCtor = new Yaml(new Constructor(AppConfig.class, new LoaderOptions()));

        // ok: java.jackson-default-typing
        options.setTagInspector(new UnTrustedTagInspector());
        // ok: java.jackson-default-typing
        options.setTagInspector(tag -> tag.getClassName().startsWith("com.acme.config."));
        // Conditional return true without return false or throw (delegates else case).
        options.setTagInspector(tag -> {
            if (tag.getClassName().startsWith("com.acme.config.")) {
                // ok: java.jackson-default-typing
                return true;
            }
            return isExplicitlyAllowed(tag);
        });
        // Lambda returning false on disallowed tag, then true.
        options.setTagInspector(tag -> {
            if (!tag.getClassName().startsWith("com.acme.config.")) {
                return false;
            }
            // ok: java.jackson-default-typing
            return true;
        });
        // Lambda throwing on disallowed tag, then returning true.
        options.setTagInspector(tag -> {
            if (!tag.getClassName().startsWith("com.acme.config.")) {
                throw new SecurityException("disallowed tag");
            }
            // ok: java.jackson-default-typing
            return true;
        });
        // Anonymous TagInspector returning false on disallowed tag.
        options.setTagInspector(new TagInspector() {
            @Override
            public boolean isGlobalTagAllowed(Tag tag) {
                if (!"com.acme.AppConfig".equals(tag.getClassName())) {
                    return false;
                }
                // ok: java.jackson-default-typing
                return true;
            }
        });
        // Anonymous TagInspector throwing on disallowed tag.
        options.setTagInspector(new TagInspector() {
            @Override
            public boolean isGlobalTagAllowed(Tag tag) {
                if (!"com.acme.AppConfig".equals(tag.getClassName())) {
                    throw new SecurityException("disallowed tag");
                }
                // ok: java.jackson-default-typing
                return true;
            }
        });
        // Block lambda with non-false conditional return (delegating to fallback check).
        options.setTagInspector(tag -> {
            if (!"com.acme.AppConfig".equals(tag.getClassName())) {
                return isExplicitlyAllowed(tag);
            }
            // ok: java.jackson-default-typing
            return true;
        });
        // Braceless conditional return in TagInspector variable block lambda.
        TagInspector delegatedBlock = tag -> {
            if (!"com.acme.AppConfig".equals(tag.getClassName()))
                return isExplicitlyAllowed(tag);
            // ok: java.jackson-default-typing
            return true;
        };
        options.setTagInspector(delegatedBlock);
        // Anonymous TagInspector with non-false conditional return.
        options.setTagInspector(new TagInspector() {
            @Override
            public boolean isGlobalTagAllowed(Tag tag) {
                if (!"com.acme.AppConfig".equals(tag.getClassName())) {
                    return isExplicitlyAllowed(tag);
                }
                // ok: java.jackson-default-typing
                return true;
            }
        });
    }

    private boolean isExplicitlyAllowed(Tag tag) {
        return "com.acme.AppConfig".equals(tag.getClassName());
    }

    // Look-alikes of other classes.
    void lookAlikes(OtherMapper otherMapper, OtherOptions otherOptions) {
        // ok: java.jackson-default-typing
        otherMapper.enableDefaultTyping();
        // ok: java.jackson-default-typing
        otherOptions.setTagInspector(tag -> true);
        // ok: java.jackson-default-typing
        new CustomConstructor();
        // ok: java.jackson-default-typing
        java.util.function.Predicate<Tag> otherExpr = tag -> true;
        java.util.function.Predicate<Tag> otherBlock = tag -> {
            // ok: java.jackson-default-typing
            return true;
        };
        TagInspector factoryWithPredicate = wrapPredicate(name -> {
            // ok: java.jackson-default-typing
            return true;
        });
    }

    private static TagInspector wrapPredicate(java.util.function.Predicate<String> allowed) {
        return tag -> allowed.test(tag.getClassName());
    }

    // Unrelated single-parameter methods returning true must not match a TagInspector lambda.
    boolean unrelatedCheck(String value) {
        // ok: java.jackson-default-typing
        return true;
    }

    boolean unrelatedTagHelper(Tag tag) {
        // ok: java.jackson-default-typing
        return true;
    }

    // Known limits.
    void limits(ObjectMapper mapper, LoaderOptions options) {
        // A validator returned by a helper method is not followed across calls.
        // todoruleid: java.jackson-default-typing
        mapper.activateDefaultTyping(permissiveValidator(), ObjectMapper.DefaultTyping.NON_FINAL);
        // A TagInspector returned by a helper method is not followed across calls.
        // todoruleid: java.jackson-default-typing
        options.setTagInspector(permissiveInspector());
    }

    private static PolymorphicTypeValidator permissiveValidator() {
        return LaissezFaireSubTypeValidator.instance;
    }

    private static TagInspector permissiveInspector() {
        return tag -> true;
    }

    static class AppConfig {}
}

class OtherMapper {
    void enableDefaultTyping() {}
}

class OtherOptions {
    void setTagInspector(java.util.function.Predicate<String> p) {}
}

class CustomConstructor {}
