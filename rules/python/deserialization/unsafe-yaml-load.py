import json
import yaml
from yaml import (
    BaseLoader,
    CBaseLoader,
    CFullLoader,
    CLoader,
    CSafeLoader,
    CUnsafeLoader,
    FullLoader,
    Loader,
    SafeLoader,
    UnsafeLoader,
    full_load,
    full_load_all,
    load,
    load_all,
    safe_load,
    safe_load_all,
    unsafe_load,
    unsafe_load_all,
)
from yaml import loader as yaml_loader
from yaml import cyaml as yaml_cyaml


# Unsafe: yaml.load() and yaml.load_all() with Loader omitted or None.
def load_without_loader(text, stream):
    # ruleid: python.unsafe-yaml-load
    a = yaml.load(text)
    # ruleid: python.unsafe-yaml-load
    b = list(yaml.load_all(text))
    # ruleid: python.unsafe-yaml-load
    c = yaml.load(stream=stream)
    # ruleid: python.unsafe-yaml-load
    d = list(yaml.load_all(stream=stream))
    # ruleid: python.unsafe-yaml-load
    e = load(text)
    # ruleid: python.unsafe-yaml-load
    f = list(load_all(text))
    # ruleid: python.unsafe-yaml-load
    g = yaml.load(text, None)
    # ruleid: python.unsafe-yaml-load
    h = yaml.load(text, Loader=None)
    # ruleid: python.unsafe-yaml-load
    i = list(yaml.load_all(text, Loader=None))
    return a, b, c, d, e, f, g, h, i


# Unsafe: yaml.unsafe_load* and yaml.full_load* shortcuts.
def load_shortcuts(text):
    # ruleid: python.unsafe-yaml-load
    a = yaml.unsafe_load(text)
    # ruleid: python.unsafe-yaml-load
    b = list(yaml.unsafe_load_all(text))
    # ruleid: python.unsafe-yaml-load
    c = yaml.full_load(text)
    # ruleid: python.unsafe-yaml-load
    d = list(yaml.full_load_all(text))
    # ruleid: python.unsafe-yaml-load
    e = unsafe_load(text)
    # ruleid: python.unsafe-yaml-load
    f = list(unsafe_load_all(text))
    # ruleid: python.unsafe-yaml-load
    g = full_load(text)
    # ruleid: python.unsafe-yaml-load
    h = list(full_load_all(text))
    return a, b, c, d, e, f, g, h


# Unsafe: explicit unsafe Loader classes, as keyword or second positional argument.
def load_with_unsafe_loaders(text):
    # ruleid: python.unsafe-yaml-load
    a = yaml.load(text, Loader=yaml.Loader)
    # ruleid: python.unsafe-yaml-load
    b = yaml.load(text, yaml.Loader)
    # ruleid: python.unsafe-yaml-load
    c = yaml.load(text, Loader=yaml.CLoader)
    # ruleid: python.unsafe-yaml-load
    d = yaml.load(text, yaml.CLoader)
    # ruleid: python.unsafe-yaml-load
    e = yaml.load(text, Loader=yaml.UnsafeLoader)
    # ruleid: python.unsafe-yaml-load
    f = yaml.load(text, yaml.UnsafeLoader)
    # ruleid: python.unsafe-yaml-load
    g = yaml.load(text, Loader=yaml.CUnsafeLoader)
    # ruleid: python.unsafe-yaml-load
    h = yaml.load(text, yaml.CUnsafeLoader)
    # ruleid: python.unsafe-yaml-load
    i = yaml.load(text, Loader=yaml.FullLoader)
    # ruleid: python.unsafe-yaml-load
    j = yaml.load(text, yaml.FullLoader)
    # ruleid: python.unsafe-yaml-load
    k = yaml.load(text, Loader=yaml.CFullLoader)
    # ruleid: python.unsafe-yaml-load
    m = yaml.load(text, yaml.CFullLoader)
    # ruleid: python.unsafe-yaml-load
    n = yaml.load(stream=text, Loader=yaml.Loader)
    return a, b, c, d, e, f, g, h, i, j, k, m, n


# Unsafe: yaml.load_all() with explicit unsafe Loader classes.
def load_all_with_unsafe_loaders(text):
    # ruleid: python.unsafe-yaml-load
    a = list(yaml.load_all(text, Loader=yaml.Loader))
    # ruleid: python.unsafe-yaml-load
    b = list(yaml.load_all(text, yaml.CLoader))
    # ruleid: python.unsafe-yaml-load
    c = list(yaml.load_all(text, Loader=yaml.UnsafeLoader))
    # ruleid: python.unsafe-yaml-load
    d = list(yaml.load_all(text, yaml.CUnsafeLoader))
    # ruleid: python.unsafe-yaml-load
    e = list(yaml.load_all(text, Loader=yaml.FullLoader))
    # ruleid: python.unsafe-yaml-load
    f = list(yaml.load_all(text, yaml.CFullLoader))
    return a, b, c, d, e, f


# Unsafe: imported loader names and submodule paths.
def load_imported_and_submodules(text):
    # ruleid: python.unsafe-yaml-load
    a = load(text, Loader=Loader)
    # ruleid: python.unsafe-yaml-load
    b = load(text, CLoader)
    # ruleid: python.unsafe-yaml-load
    c = load(text, Loader=UnsafeLoader)
    # ruleid: python.unsafe-yaml-load
    d = load(text, CUnsafeLoader)
    # ruleid: python.unsafe-yaml-load
    e = load(text, Loader=FullLoader)
    # ruleid: python.unsafe-yaml-load
    f = load(text, CFullLoader)
    # ruleid: python.unsafe-yaml-load
    g = yaml.load(text, Loader=yaml_loader.Loader)
    # ruleid: python.unsafe-yaml-load
    h = yaml.load(text, Loader=yaml_loader.UnsafeLoader)
    # ruleid: python.unsafe-yaml-load
    i = yaml.load(text, Loader=yaml_loader.FullLoader)
    # ruleid: python.unsafe-yaml-load
    j = yaml.load(text, Loader=yaml_cyaml.CLoader)
    # ruleid: python.unsafe-yaml-load
    k = yaml.load(text, Loader=yaml_cyaml.CUnsafeLoader)
    # ruleid: python.unsafe-yaml-load
    m = yaml.load(text, Loader=yaml_cyaml.CFullLoader)
    # Local variable bound to each unsafe loader.
    l1 = yaml.Loader
    # ruleid: python.unsafe-yaml-load
    n1 = yaml.load(text, Loader=l1)
    l2 = yaml.CLoader
    # ruleid: python.unsafe-yaml-load
    n2 = yaml.load(text, l2)
    l3 = yaml.UnsafeLoader
    # ruleid: python.unsafe-yaml-load
    n3 = yaml.load(text, Loader=l3)
    l4 = yaml.CUnsafeLoader
    # ruleid: python.unsafe-yaml-load
    n4 = list(yaml.load_all(text, Loader=l4))
    l5 = yaml.FullLoader
    # ruleid: python.unsafe-yaml-load
    n5 = list(yaml.load_all(text, l5))
    l6 = yaml.CFullLoader
    # ruleid: python.unsafe-yaml-load
    n6 = yaml.load(text, Loader=l6)
    l7 = yaml_loader.Loader
    # ruleid: python.unsafe-yaml-load
    n7 = yaml.load(text, Loader=l7)
    l8 = yaml_loader.UnsafeLoader
    # ruleid: python.unsafe-yaml-load
    n8 = yaml.load(text, l8)
    l9 = yaml_loader.FullLoader
    # ruleid: python.unsafe-yaml-load
    n9 = yaml.load(text, Loader=l9)
    l10 = yaml_cyaml.CLoader
    # ruleid: python.unsafe-yaml-load
    n10 = list(yaml.load_all(text, Loader=l10))
    l11 = yaml_cyaml.CUnsafeLoader
    # ruleid: python.unsafe-yaml-load
    n11 = list(yaml.load_all(text, l11))
    l12 = yaml_cyaml.CFullLoader
    # ruleid: python.unsafe-yaml-load
    n12 = yaml.load(text, Loader=l12)
    return a, b, c, d, e, f, g, h, i, j, k, m, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11, n12


# Unsafe: C-accelerated unsafe loader fallback aliased to a local name.
def load_unsafe_alias(text):
    try:
        from yaml import CLoader as UnsafeYmlLoader
    except ImportError:
        from yaml import Loader as UnsafeYmlLoader
    # ruleid: python.unsafe-yaml-load
    return yaml.load(text, Loader=UnsafeYmlLoader)


# Safe: safe_load, safe_load_all, SafeLoader, CSafeLoader, BaseLoader, CBaseLoader.
def load_safe(text):
    # ok: python.unsafe-yaml-load
    a = yaml.safe_load(text)
    # ok: python.unsafe-yaml-load
    b = list(yaml.safe_load_all(text))
    # ok: python.unsafe-yaml-load
    c = safe_load(text)
    # ok: python.unsafe-yaml-load
    d = list(safe_load_all(text))
    # ok: python.unsafe-yaml-load
    e = yaml.load(text, Loader=yaml.SafeLoader)
    # ok: python.unsafe-yaml-load
    f = yaml.load(text, yaml.SafeLoader)
    # ok: python.unsafe-yaml-load
    g = yaml.load(text, Loader=yaml.CSafeLoader)
    # ok: python.unsafe-yaml-load
    h = yaml.load(text, yaml.CSafeLoader)
    # ok: python.unsafe-yaml-load
    i = yaml.load(text, Loader=yaml.BaseLoader)
    # ok: python.unsafe-yaml-load
    j = yaml.load(text, yaml.BaseLoader)
    # ok: python.unsafe-yaml-load
    k = yaml.load(text, Loader=yaml.CBaseLoader)
    # ok: python.unsafe-yaml-load
    m = yaml.load(text, yaml.CBaseLoader)
    # ok: python.unsafe-yaml-load
    n = list(yaml.load_all(text, Loader=yaml.SafeLoader))
    # ok: python.unsafe-yaml-load
    o = list(yaml.load_all(text, CSafeLoader))
    # ok: python.unsafe-yaml-load
    p = load(text, Loader=SafeLoader)
    # ok: python.unsafe-yaml-load
    q = load(text, BaseLoader)
    # ok: python.unsafe-yaml-load
    r = load(text, CBaseLoader)
    # ok: python.unsafe-yaml-load
    s = yaml.dump({"a": 1})
    # ok: python.unsafe-yaml-load
    t = yaml.safe_dump({"a": 1})
    return a, b, c, d, e, f, g, h, i, j, k, m, n, o, p, q, r, s, t


# Safe: PyYAML documented C-accelerated SafeLoader fallback aliased to a local name.
def load_safe_alias(text):
    try:
        from yaml import CSafeLoader as SafeYmlLoader
    except ImportError:
        from yaml import SafeLoader as SafeYmlLoader
    # ok: python.unsafe-yaml-load
    return yaml.load(text, Loader=SafeYmlLoader)


# Safe: custom SafeLoader subclass.
class IncludeLoader(yaml.SafeLoader):
    pass


def load_custom_safe(text):
    # ok: python.unsafe-yaml-load
    return yaml.load(text, Loader=IncludeLoader)


# Safe: ruamel.yaml in safe mode and look-alike load() calls from other libraries.
class CustomStore:
    def load(self, data):
        return data

    def load_all(self, data):
        return [data]


def load_lookalikes(text, fh):
    from ruamel.yaml import YAML

    ryaml = YAML(typ="safe")
    # ok: python.unsafe-yaml-load
    a = ryaml.load(text)
    # ok: python.unsafe-yaml-load
    b = list(ryaml.load_all(text))
    # ok: python.unsafe-yaml-load
    c = json.load(fh)
    store = CustomStore()
    # ok: python.unsafe-yaml-load
    d = store.load(text)
    # ok: python.unsafe-yaml-load
    e = store.load_all(text)
    return a, b, c, d, e


# Safe: canonical ruamel.yaml variable named `yaml` and parameter named `yaml`.
def load_ruamel_named_yaml_safe(raw):
    from ruamel.yaml import YAML

    yaml = YAML(typ="safe")
    # ok: python.unsafe-yaml-load
    a = yaml.load(raw)
    # ok: python.unsafe-yaml-load
    b = list(yaml.load_all(raw))
    return a, b


def load_ruamel_named_yaml_default(raw):
    from ruamel.yaml import YAML

    yaml = YAML()
    # ok: python.unsafe-yaml-load
    return yaml.load(raw)


def load_param_named_yaml(yaml, raw):
    # ok: python.unsafe-yaml-load
    return yaml.load(raw)


# Known limits: custom subclass of an unsafe loader is not followed.
class CustomUnsafeLoader(yaml.UnsafeLoader):
    pass


def load_custom_unsafe(text):
    # todoruleid: python.unsafe-yaml-load
    return yaml.load(text, Loader=CustomUnsafeLoader)


# Known limits: arguments unpacked via *args or **kwargs are not read.
def load_unpacked_kwargs(text):
    opts = {"Loader": yaml.UnsafeLoader}
    # todoruleid: python.unsafe-yaml-load
    a = yaml.load(text, **opts)
    all_opts = {"stream": text, "Loader": yaml.SafeLoader}
    # ok: python.unsafe-yaml-load
    b = yaml.load(**all_opts)
    # ok: python.unsafe-yaml-load
    b2 = list(yaml.load_all(**all_opts))
    safe_args = (text, yaml.SafeLoader)
    # ok: python.unsafe-yaml-load
    c = yaml.load(*safe_args)
    # ok: python.unsafe-yaml-load
    c2 = list(yaml.load_all(*safe_args))
    return a, b, b2, c, c2


# Known limits: direct instantiation of an unsafe loader class is not reported.
def load_direct_loader_class(text):
    # todoruleid: python.unsafe-yaml-load
    return yaml.Loader(text).get_data()
