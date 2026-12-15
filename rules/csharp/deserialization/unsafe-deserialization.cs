using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
using System.Runtime.Serialization.Formatters.Soap;
using System.Text.Json;
using System.Web.Script.Serialization;
using System.Web.UI;
using Newtonsoft.Json;

public class Formatters
{
    private readonly BinaryFormatter _field = new BinaryFormatter();

    // The formatter named in the same expression.
    public object InPlace(Stream s)
    {
        // ruleid: csharp.unsafe-deserialization
        return new BinaryFormatter().Deserialize(s);
    }

    // A local variable, typed or declared with var.
    public object Local(Stream s)
    {
        BinaryFormatter typed = new BinaryFormatter();
        // ruleid: csharp.unsafe-deserialization
        return typed.Deserialize(s);
    }

    public object LocalVar(Stream s)
    {
        var formatter = new BinaryFormatter();
        formatter.Binder = new MyBinder();
        // ruleid: csharp.unsafe-deserialization
        return formatter.Deserialize(s);
    }

    // A field and a parameter.
    public object FromField(Stream s)
    {
        // ruleid: csharp.unsafe-deserialization
        return _field.Deserialize(s);
    }

    public object FromParameter(BinaryFormatter given, Stream s)
    {
        // ruleid: csharp.unsafe-deserialization
        return given.Deserialize(s);
    }

    // Fully qualified type names.
    public object Qualified(Stream s)
    {
        var f = new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter();
        // ruleid: csharp.unsafe-deserialization
        return f.Deserialize(s);
    }

    public object Soap(Stream s)
    {
        var f = new SoapFormatter();
        // ruleid: csharp.unsafe-deserialization
        return f.Deserialize(s);
    }

    public object NetDataContract(Stream s)
    {
        var f = new NetDataContractSerializer();
        // ruleid: csharp.unsafe-deserialization
        return f.Deserialize(s);
    }

    public object NetDataContractRead(Stream s)
    {
        var f = new NetDataContractSerializer();
        // ruleid: csharp.unsafe-deserialization
        return f.ReadObject(s);
    }

    public object Los(string state)
    {
        var f = new LosFormatter();
        // ruleid: csharp.unsafe-deserialization
        return f.Deserialize(state);
    }

    public object ObjectState(string state)
    {
        var f = new ObjectStateFormatter();
        // ruleid: csharp.unsafe-deserialization
        return f.Deserialize(state);
    }

    // Serialising is not the danger.
    public void Write(Stream s, object o)
    {
        var f = new BinaryFormatter();
        // ok: csharp.unsafe-deserialization
        f.Serialize(s, o);
    }

    // The safe serializers named in the Microsoft guidance.
    public object Safe(Stream s, string text)
    {
        var xml = new System.Xml.Serialization.XmlSerializer(typeof(Order));
        // ok: csharp.unsafe-deserialization
        var a = xml.Deserialize(s);
        var dc = new DataContractSerializer(typeof(Order));
        // ok: csharp.unsafe-deserialization
        var b = dc.ReadObject(s);
        // ok: csharp.unsafe-deserialization
        return JsonSerializer.Deserialize<Order>(text);
    }

    // A look-alike class with the same method names.
    public object LookAlike(Stream s)
    {
        var f = new CsvFormatter();
        // ok: csharp.unsafe-deserialization
        return f.Deserialize(s);
    }
}

public class JsonNet
{
    public Order Settings(string json)
    {
        // ruleid: csharp.unsafe-deserialization
        var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto };
        return JsonConvert.DeserializeObject<Order>(json, s);
    }

    public Order All(string json)
    {
        return JsonConvert.DeserializeObject<Order>(json, new JsonSerializerSettings
        {
            Formatting = Formatting.None,
            // ruleid: csharp.unsafe-deserialization
            TypeNameHandling = TypeNameHandling.All,
        });
    }

    public Order Objects(string json)
    {
        var s = new JsonSerializerSettings();
        // ruleid: csharp.unsafe-deserialization
        s.TypeNameHandling = TypeNameHandling.Objects;
        return JsonConvert.DeserializeObject<Order>(json, s);
    }

    public Order Arrays(string json)
    {
        var serializer = new JsonSerializer();
        // ruleid: csharp.unsafe-deserialization
        serializer.TypeNameHandling = Newtonsoft.Json.TypeNameHandling.Arrays;
        return serializer.Deserialize<Order>(new JsonTextReader(new StringReader(json)));
    }

    public void Defaults()
    {
        // ruleid: csharp.unsafe-deserialization
        JsonConvert.DefaultSettings = () => new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto };
    }

    // The settings of an ASP.NET Core or Web API formatter.
    public void Mvc(Microsoft.AspNetCore.Mvc.MvcNewtonsoftJsonOptions o)
    {
        // ruleid: csharp.unsafe-deserialization
        o.SerializerSettings.TypeNameHandling = TypeNameHandling.Auto;
    }

    // None is the default and safe.
    public Order None(string json)
    {
        // ok: csharp.unsafe-deserialization
        var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        // ok: csharp.unsafe-deserialization
        s.TypeNameHandling = TypeNameHandling.None;
        return JsonConvert.DeserializeObject<Order>(json, s);
    }

    public Order Plain(string json)
    {
        // ok: csharp.unsafe-deserialization
        return JsonConvert.DeserializeObject<Order>(json);
    }

    // Another library with a property of that name.
    public void LookAlike(WireOptions o)
    {
        // ok: csharp.unsafe-deserialization
        o.TypeNameHandling = WireMode.Auto;
    }
}

// Attributes of Json.NET.
public class Envelope
{
    // ruleid: csharp.unsafe-deserialization
    [JsonProperty(TypeNameHandling = TypeNameHandling.Auto)]
    public object Payload { get; set; }

    // ruleid: csharp.unsafe-deserialization
    [JsonProperty("items", TypeNameHandling = TypeNameHandling.Arrays)]
    public object[] Items { get; set; }

    // ok: csharp.unsafe-deserialization
    [JsonProperty(TypeNameHandling = TypeNameHandling.None)]
    public object Safe { get; set; }
}

// ruleid: csharp.unsafe-deserialization
[JsonObject(ItemTypeNameHandling = TypeNameHandling.Objects)]
public class Wrapper
{
}

public class Scripts
{
    public object Simple(string json)
    {
        // ruleid: csharp.unsafe-deserialization
        var serializer = new JavaScriptSerializer(new SimpleTypeResolver());
        return serializer.DeserializeObject(json);
    }

    public object NoResolver(string json)
    {
        // ok: csharp.unsafe-deserialization
        var serializer = new JavaScriptSerializer();
        return serializer.DeserializeObject(json);
    }

    public object Null(string json)
    {
        // ok: csharp.unsafe-deserialization
        var serializer = new JavaScriptSerializer(null);
        return serializer.DeserializeObject(json);
    }
}

public class Limits
{
    public Order FromVariable(string json, TypeNameHandling handling)
    {
        // The value is not visible here.
        // todoruleid: csharp.unsafe-deserialization
        var s = new JsonSerializerSettings { TypeNameHandling = handling };
        return JsonConvert.DeserializeObject<Order>(json, s);
    }

    public Order WithBinder(string json)
    {
        // A binder that allows only listed types makes TypeNameHandling acceptable; it is not looked at.
        // todook: csharp.unsafe-deserialization
        var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto, SerializationBinder = new AllowListBinder() };
        return JsonConvert.DeserializeObject<Order>(json, s);
    }

    public object ResolverInVariable(string json)
    {
        var resolver = new SimpleTypeResolver();
        // The resolver is not followed through a variable.
        // todoruleid: csharp.unsafe-deserialization
        var serializer = new JavaScriptSerializer(resolver);
        return serializer.DeserializeObject(json);
    }

    public object FromFactory(Stream s)
    {
        // The formatter comes from a helper of unknown type.
        // todoruleid: csharp.unsafe-deserialization
        return FormatterFactory.Create().Deserialize(s);
    }
}

namespace RequestChosenTypeTests
{
    using System.Collections.Generic;
    using System.Reflection;
    using System.Runtime.Serialization.Json;
    using System.Xml;
    using System.Xml.Serialization;
    using Microsoft.AspNetCore.Mvc;
    using Microsoft.AspNetCore.Mvc.RazorPages;

    public class ImportController : ControllerBase
    {
        private readonly XmlSerializerFactory _factory = new XmlSerializerFactory();

        private static readonly Dictionary<string, string> AllowedMap = new()
        {
            ["order"] = "MyApp.Order",
            ["sub"] = "MyApp.SubOrder",
        };

        private static readonly HashSet<string> AllowedSet = new()
        {
            "MyApp.Order",
            "MyApp.SubOrder",
        };

        private static readonly Dictionary<string, string> MutatedMap = new()
        {
            ["order"] = "MyApp.Order",
        };

        private static readonly HashSet<string> MutatedSet = new()
        {
            "MyApp.Order",
        };

        public IActionResult MutateTables(string key, string val)
        {
            MutatedMap[key] = val;
            MutatedSet.Add(val);
            return Ok();
        }

        public IActionResult DirectAndOverloads(string payloadType, string extra, bool flag, [FromBody] ImportRequest body)
        {
            // ruleid: csharp.unsafe-deserialization
            var s1 = new XmlSerializer(Type.GetType(payloadType)!);
            // ruleid: csharp.unsafe-deserialization
            var s2 = new XmlSerializer(Type.GetType("MyApp." + payloadType, throwOnError: true)!);
            // ruleid: csharp.unsafe-deserialization
            var s3 = new XmlSerializer(Type.GetType(payloadType)!, new XmlRootAttribute("item"));
            // ruleid: csharp.unsafe-deserialization
            var s4 = new XmlSerializer(typeof(Order), new[] { Type.GetType(extra)! });
            // ruleid: csharp.unsafe-deserialization
            var s5 = new XmlSerializer(typeof(Order), new XmlAttributeOverrides(), new[] { Type.GetType(extra)! }, new XmlRootAttribute("item"), "urn:app");
            // ruleid: csharp.unsafe-deserialization
            var s6 = new System.Xml.Serialization.XmlSerializer(System.Type.GetType(payloadType)!);
            // ruleid: csharp.unsafe-deserialization
            var s7 = new XmlSerializer(type: Type.GetType(payloadType)!);
            // ruleid: csharp.unsafe-deserialization
            var s8 = new XmlSerializer(typeof(Order), extraTypes: new[] { Type.GetType(extra)! });
            // ruleid: csharp.unsafe-deserialization
            XmlSerializer s9 = new(Type.GetType(payloadType)!);

            var chosen = Type.GetType("MyApp." + payloadType);
            // ruleid: csharp.unsafe-deserialization
            var s10 = new XmlSerializer(chosen!);
            // ruleid: csharp.unsafe-deserialization
            var s10a = new System.Xml.Serialization.XmlSerializer(chosen!);
            // ruleid: csharp.unsafe-deserialization
            XmlSerializer s10t = new(chosen!);
            // ruleid: csharp.unsafe-deserialization
            var s10n = new XmlSerializer(type: chosen!);

            var fullName = "MyApp." + payloadType;
            // ruleid: csharp.unsafe-deserialization
            var s10b = new XmlSerializer(Type.GetType(fullName)!);
            var fullNameType = Type.GetType(fullName)!;
            // ruleid: csharp.unsafe-deserialization
            var s10c = new XmlSerializer(fullNameType);

            Type? typedChosen = Type.GetType(payloadType);
            // ruleid: csharp.unsafe-deserialization
            var s11 = new DataContractSerializer(typedChosen!);

            var extraArr = new[] { Type.GetType(extra)! };
            // ruleid: csharp.unsafe-deserialization
            var s12 = new XmlSerializer(typeof(Order), extraArr);
            // ruleid: csharp.unsafe-deserialization
            var s12n = new XmlSerializer(typeof(Order), extraTypes: extraArr);
            // ruleid: csharp.unsafe-deserialization
            var s11n = new DataContractSerializer(typeof(Order), knownTypes: extraArr);
            // ruleid: csharp.unsafe-deserialization
            var s11m = new DataContractJsonSerializer(typeof(Order), knownTypes: extraArr);

            var extraSingle = Type.GetType(extra)!;
            var extraList = new[] { extraSingle };
            // ruleid: csharp.unsafe-deserialization
            var s13 = new DataContractSerializer(typeof(Order), extraList);
            // ruleid: csharp.unsafe-deserialization
            var s13b = new DataContractJsonSerializer(typeof(Order), extraList);
            // ruleid: csharp.unsafe-deserialization
            var s13c = _factory.CreateSerializer(chosen!);
            // ruleid: csharp.unsafe-deserialization
            var s13d = XmlSerializer.FromTypes(new[] { chosen! });
            // ruleid: csharp.unsafe-deserialization
            var s13e = new XmlSerializer(typeof(Order), extraList);
            // ruleid: csharp.unsafe-deserialization
            var s13f = new System.Xml.Serialization.XmlSerializer(typeof(Order), extraList);
            // ruleid: csharp.unsafe-deserialization
            XmlSerializer s13g = new(typeof(Order), extraList);
            // ruleid: csharp.unsafe-deserialization
            var s13h = _factory.CreateSerializer(typeof(Order), extraList);
            // ruleid: csharp.unsafe-deserialization
            var s13i = XmlSerializer.FromTypes(extraList);
            // ruleid: csharp.unsafe-deserialization
            var s13j = new XmlSerializer(typeof(Order), extraTypes: extraList);
            // ruleid: csharp.unsafe-deserialization
            var s13k = new DataContractSerializer(typeof(Order), knownTypes: extraList);
            // ruleid: csharp.unsafe-deserialization
            var s13l = new DataContractJsonSerializer(typeof(Order), knownTypes: extraList);

            // ruleid: csharp.unsafe-deserialization
            var s14 = new XmlSerializerFactory().CreateSerializer(Type.GetType(payloadType)!);
            // ruleid: csharp.unsafe-deserialization
            var s15 = new XmlSerializerFactory().CreateSerializer(typeof(Order), new[] { Type.GetType(extra)! });
            var localFactory = new XmlSerializerFactory();
            // ruleid: csharp.unsafe-deserialization
            var s16 = localFactory.CreateSerializer(typeof(Order), new XmlAttributeOverrides(), new[] { Type.GetType(extra)! }, new XmlRootAttribute("item"), "urn:app");
            // ruleid: csharp.unsafe-deserialization
            var s17 = _factory.CreateSerializer(Type.GetType(payloadType)!);

            // ruleid: csharp.unsafe-deserialization
            var s18 = XmlSerializer.FromTypes(new[] { typeof(Order).Assembly.GetType(extra)! });
            // ruleid: csharp.unsafe-deserialization
            var s19 = XmlSerializer.FromTypes(new[] { Assembly.GetExecutingAssembly().GetType(extra)! });
            var asm = typeof(Order).Assembly;
            // ruleid: csharp.unsafe-deserialization
            var s20 = new DataContractSerializer(asm.GetType(payloadType)!);
            var tAsmVar = asm.GetType(payloadType);
            // ruleid: csharp.unsafe-deserialization
            var s20a = new XmlSerializer(tAsmVar!);
            var tTypeofAsm = typeof(Order).Assembly.GetType(payloadType);
            // ruleid: csharp.unsafe-deserialization
            var s20b = new XmlSerializer(tTypeofAsm!);
            var tSys = System.Type.GetType(payloadType);
            // ruleid: csharp.unsafe-deserialization
            var s20c = new XmlSerializer(tSys!);
            var execAsm = Assembly.GetExecutingAssembly();
            // ruleid: csharp.unsafe-deserialization
            var s20d = new XmlSerializer(execAsm.GetType(payloadType)!);
            var tExecAsm = execAsm.GetType(payloadType);
            // ruleid: csharp.unsafe-deserialization
            var s20e = new XmlSerializer(tExecAsm!);

            // ruleid: csharp.unsafe-deserialization
            var s21 = new DataContractSerializer(Type.GetType(payloadType)!);
            // ruleid: csharp.unsafe-deserialization
            var s22 = new DataContractSerializer(typeof(Order), new[] { Type.GetType(extra)! });
            // ruleid: csharp.unsafe-deserialization
            var s23 = new DataContractSerializer(typeof(Order), "root", "urn:ns", new[] { Type.GetType(extra)! });
            // ruleid: csharp.unsafe-deserialization
            var s24 = new DataContractSerializer(typeof(Order), knownTypes: new[] { Type.GetType(extra)! });

            // ruleid: csharp.unsafe-deserialization
            var s25 = new DataContractJsonSerializer(Type.GetType(payloadType)!);
            // ruleid: csharp.unsafe-deserialization
            var s26 = new DataContractJsonSerializer(typeof(Order), new[] { Type.GetType(extra)! });
            // ruleid: csharp.unsafe-deserialization
            var s27 = new DataContractJsonSerializer(typeof(Order), "root", new[] { Type.GetType(extra)! });
            // ruleid: csharp.unsafe-deserialization
            var s28 = new DataContractJsonSerializer(typeof(Order), knownTypes: new[] { Type.GetType(extra)! });

            // ruleid: csharp.unsafe-deserialization
            var s29 = new XmlSerializer(Type.GetType(body.TypeName)!);
            // ruleid: csharp.unsafe-deserialization
            var s30 = new XmlSerializer(Type.GetType(MutatedMap[payloadType])!);
            // ruleid: csharp.unsafe-deserialization
            var s31 = new XmlSerializer(Type.GetType(AllowedMap.GetValueOrDefault(payloadType, extra))!);
            // ruleid: csharp.unsafe-deserialization
            var s32 = new XmlSerializer(Type.GetType(AllowedSet.Contains(payloadType) ? payloadType : extra)!);
            // ruleid: csharp.unsafe-deserialization
            var s33 = new XmlSerializer(Type.GetType(flag ? payloadType : "MyApp.Order")!);

            if (MutatedSet.Contains(payloadType))
            {
                // ruleid: csharp.unsafe-deserialization
                var s34 = new XmlSerializer(Type.GetType(payloadType)!);
            }

            // A safe first argument must not mask a tainted extraTypes argument in the same call.
            // ruleid: csharp.unsafe-deserialization
            var s35 = new XmlSerializer(Type.GetType(AllowedMap[payloadType])!, new[] { Type.GetType(extra)! });
            // ruleid: csharp.unsafe-deserialization
            var s36 = new XmlSerializer(Type.GetType(flag ? "MyApp.Order" : "MyApp.SubOrder")!, new[] { Type.GetType(extra)! });
            // ruleid: csharp.unsafe-deserialization
            var s37 = new XmlSerializer(Type.GetType(AllowedMap[payloadType])!, new[] { Type.GetType(payloadType)! });
            // ruleid: csharp.unsafe-deserialization
            var s38 = new XmlSerializer(Type.GetType(AllowedMap[payloadType])!, new[] { Type.GetType(MutatedMap[extra])! });
            // ruleid: csharp.unsafe-deserialization
            var s39 = new XmlSerializer(Type.GetType(AllowedMap[payloadType] + extra)!);

            return Ok();
        }

        public IActionResult FromRequestMembers(Assembly asm)
        {
            // ruleid: csharp.unsafe-deserialization
            var r1 = new XmlSerializer(Type.GetType(Request.Query["type"]!)!);
            // ruleid: csharp.unsafe-deserialization
            var r1b = new XmlSerializer(typeof(Order), new[] { Type.GetType(Request.Query["extra"]!)! });
            // ruleid: csharp.unsafe-deserialization
            var r1c = new DataContractSerializer(Type.GetType(Request.Query["dc"]!)!);
            // ruleid: csharp.unsafe-deserialization
            var r1d = new DataContractJsonSerializer(Type.GetType(Request.Query["dcj"]!)!);
            // ruleid: csharp.unsafe-deserialization
            var r1e = _factory.CreateSerializer(Type.GetType(Request.Query["fac"]!)!);
            // ruleid: csharp.unsafe-deserialization
            var r1f = XmlSerializer.FromTypes(new[] { Type.GetType(Request.Query["ft"]!)! });
            // ruleid: csharp.unsafe-deserialization
            var rMask = new XmlSerializer(Type.GetType(Request.Query["a"] == "sub" ? "MyApp.SubOrder" : "MyApp.Order")!, new[] { Type.GetType(Request.Query["extra"]!)! });

            // Request data in the XML root attribute (not in Type.GetType) is safe.
            // ok: csharp.unsafe-deserialization
            var rOkRoot = new XmlSerializer(Type.GetType("MyApp.Order")!, new XmlRootAttribute(Request.Query["root"]!));
            // Allow-list and literal-ternary on Request.* directly (inline, local string, and local Type) are safe.
            // ok: csharp.unsafe-deserialization
            var rOkAllow = new XmlSerializer(Type.GetType(AllowedMap[Request.Query["type"]!])!);
            // ok: csharp.unsafe-deserialization
            var rOkAllowDef1 = new XmlSerializer(Type.GetType(AllowedMap.GetValueOrDefault(Request.Query["type"]!)!)!);
            // ok: csharp.unsafe-deserialization
            var rOkAllowDef2 = new XmlSerializer(Type.GetType(AllowedMap.GetValueOrDefault(Request.Query["type"]!, "MyApp.Order"))!);
            var rRawContains = Request.Query["type"].ToString();
            // ok: csharp.unsafe-deserialization
            var rOkAllowContains = new XmlSerializer(Type.GetType(AllowedSet.Contains(rRawContains) ? rRawContains : "MyApp.Order")!);
            // ok: csharp.unsafe-deserialization
            var rOkTern = new XmlSerializer(Type.GetType(Request.Query["type"] == "sub" ? "MyApp.SubOrder" : "MyApp.Order")!);
            var rOkSafeHop = AllowedMap[Request.Query["type"]!];
            // ok: csharp.unsafe-deserialization
            var rOkSafeHopUse = new XmlSerializer(Type.GetType(rOkSafeHop)!);
            var rOkSafeHopBang = AllowedMap[Request.Query["type"]!]!;
            // ok: csharp.unsafe-deserialization
            var rOkSafeHopBangUse = new XmlSerializer(Type.GetType(rOkSafeHopBang)!);
            var rOkSafeDef1 = AllowedMap.GetValueOrDefault(Request.Query["type"]!);
            // ok: csharp.unsafe-deserialization
            var rOkSafeDef1Use = new XmlSerializer(Type.GetType(rOkSafeDef1!)!);
            var rOkSafeDef1Bang = AllowedMap.GetValueOrDefault(Request.Query["type"]!)!;
            // ok: csharp.unsafe-deserialization
            var rOkSafeDef1BangUse = new XmlSerializer(Type.GetType(rOkSafeDef1Bang)!);
            var rOkSafeDef2 = AllowedMap.GetValueOrDefault(Request.Query["type"]!, "MyApp.Order");
            // ok: csharp.unsafe-deserialization
            var rOkSafeDef2Use = new XmlSerializer(Type.GetType(rOkSafeDef2)!);
            var rOkSafeDef2Bang = AllowedMap.GetValueOrDefault(Request.Query["type"]!, "MyApp.Order")!;
            // ok: csharp.unsafe-deserialization
            var rOkSafeDef2BangUse = new XmlSerializer(Type.GetType(rOkSafeDef2Bang)!);
            var rOkSafeContains = AllowedSet.Contains(Request.Path.Value!) ? Request.Path.Value! : "MyApp.Order";
            // ok: csharp.unsafe-deserialization
            var rOkSafeContainsUse = new XmlSerializer(Type.GetType(rOkSafeContains)!);
            var rOkSafeTern = Request.Query["type"] == "sub" ? "MyApp.SubOrder" : "MyApp.Order";
            // ok: csharp.unsafe-deserialization
            var rOkSafeTernUse = new XmlSerializer(Type.GetType(rOkSafeTern)!);
            var rOkSafeSwitch = Request.Query["type"].ToString() switch
            {
                "sub" => "MyApp.SubOrder",
                _ => "MyApp.Order",
            };
            // ok: csharp.unsafe-deserialization
            var rOkSafeSwitchUse = new XmlSerializer(Type.GetType(rOkSafeSwitch)!);
            var rOkAllowLocal = Type.GetType(AllowedMap[Request.Query["type"]!])!;
            // ok: csharp.unsafe-deserialization
            var rOkAllowLocalUse = new XmlSerializer(rOkAllowLocal);

            // Local Type and Type[] built from Request.* directly.
            var rqType = Type.GetType(Request.Query["type"]!)!;
            // ruleid: csharp.unsafe-deserialization
            var r1g = new XmlSerializer(rqType);
            var rqExtra = new[] { Type.GetType(Request.Query["extra"]!)! };
            // ruleid: csharp.unsafe-deserialization
            var r1h = new XmlSerializer(typeof(Order), rqExtra);
            var tAsmLocal = asm.GetType(Request.Query["asmType"]!);
            // ruleid: csharp.unsafe-deserialization
            var r1i = new XmlSerializer(tAsmLocal!);

            var headerType = Request.Headers["X-Type"].ToString();
            // ruleid: csharp.unsafe-deserialization
            var r2 = new DataContractSerializer(Type.GetType(headerType)!);

            // ruleid: csharp.unsafe-deserialization
            var r3 = new XmlSerializer(Type.GetType(HttpContext?.Request.Query["type"]!)!);

            using var reader = XmlReader.Create(Request.Body);
            reader.MoveToContent();
            var job = Type.GetType("Jobs." + reader.GetAttribute("kind"), throwOnError: false);
            // ruleid: csharp.unsafe-deserialization
            var r4 = new DataContractSerializer(job!);

            using (var sr = new StreamReader(Request.Body))
            {
                var xml = sr.ReadToEnd();
                var doc = new XmlDocument();
                doc.LoadXml(xml);
                var t = Type.GetType(doc.DocumentElement!.GetAttribute("type"));
                // ruleid: csharp.unsafe-deserialization
                var r5 = new XmlSerializer(t!);
            }

            var doc2 = new XmlDocument();
            doc2.Load(Request.Body);
            var t2 = Type.GetType(doc2.DocumentElement!.GetAttribute("type"));
            // ruleid: csharp.unsafe-deserialization
            var r6 = new XmlSerializer(t2!);

            if (Request.Query.TryGetValue("type", out var tv))
            {
                // ruleid: csharp.unsafe-deserialization
                var r7 = new XmlSerializer(asm.GetType(tv!)!);
            }

            var doc3 = new XmlDocument();
            doc3.Load(HttpContext.Request.Body);
            foreach (XmlElement node in doc3.SelectNodes("items/item")!)
            {
                string itemType = node.GetAttribute("kind");
                // ruleid: csharp.unsafe-deserialization
                var r8 = new XmlSerializer(Type.GetType(itemType)!);
            }

            foreach (var node2 in doc3.SelectNodes("items/alt")!)
            {
                var altType = ((XmlElement)node2).GetAttribute("kind");
                // ruleid: csharp.unsafe-deserialization
                var r9 = new DataContractSerializer(Type.GetType(altType)!);
            }

            return Ok();
        }

        public IActionResult SafeCases(string payloadType, int id, bool ignoreCase, [FromServices] ITypeNameProvider svc)
        {
            // ok: csharp.unsafe-deserialization
            var ok1 = new XmlSerializer(typeof(Order));
            // ok: csharp.unsafe-deserialization
            var ok2 = new XmlSerializer(typeof(Order), new[] { typeof(SubOrder) });
            // ok: csharp.unsafe-deserialization
            var ok3 = new XmlSerializerFactory().CreateSerializer(typeof(Order));
            // ok: csharp.unsafe-deserialization
            var ok4 = XmlSerializer.FromTypes(new[] { typeof(Order) });
            // ok: csharp.unsafe-deserialization
            var ok5 = new DataContractSerializer(typeof(Order), new[] { typeof(SubOrder) });
            // ok: csharp.unsafe-deserialization
            var ok6 = new DataContractJsonSerializer(typeof(Order));

            // ok: csharp.unsafe-deserialization
            var ok7 = new XmlSerializer(Type.GetType("MyApp.Order")!);
            const string FixedName = "MyApp.Order";
            // ok: csharp.unsafe-deserialization
            var ok8 = new XmlSerializer(Type.GetType(FixedName)!);
            var fixedType = Type.GetType("MyApp.Order")!;
            // ok: csharp.unsafe-deserialization
            var ok9 = new DataContractSerializer(fixedType);
            // ok: csharp.unsafe-deserialization
            var ok10 = new XmlSerializer(typeof(Order).Assembly.GetType("MyApp.Order")!);

            // ok: csharp.unsafe-deserialization
            var ok11 = new XmlSerializer(Type.GetType(svc.DefaultName)!);
            // ok: csharp.unsafe-deserialization
            var ok12 = new XmlSerializer(Type.GetType("MyApp.Order" + id)!);
            // ok: csharp.unsafe-deserialization
            var ok13 = new XmlSerializer(Type.GetType("MyApp.Order", false, ignoreCase)!);

            // ok: csharp.unsafe-deserialization
            var ok14 = new XmlSerializer(Type.GetType(AllowedMap[payloadType])!);
            var mapped = AllowedMap[payloadType];
            // ok: csharp.unsafe-deserialization
            var ok15 = new XmlSerializer(Type.GetType(mapped)!);
            var mappedBang = AllowedMap[payloadType]!;
            // ok: csharp.unsafe-deserialization
            var ok15b = new XmlSerializer(Type.GetType(mappedBang)!);
            // ok: csharp.unsafe-deserialization
            var ok16 = new XmlSerializer(Type.GetType(AllowedMap.GetValueOrDefault(payloadType, "MyApp.Order"))!);
            // ok: csharp.unsafe-deserialization
            var ok16a = new XmlSerializer(Type.GetType(AllowedMap.GetValueOrDefault(payloadType))!);
            // ok: csharp.unsafe-deserialization
            var ok16b = new XmlSerializer(Type.GetType(AllowedMap.GetValueOrDefault(payloadType)!)!);
            var mappedDefault1 = AllowedMap.GetValueOrDefault(payloadType);
            // ok: csharp.unsafe-deserialization
            var ok16c = new XmlSerializer(Type.GetType(mappedDefault1!)!);
            var mappedDefault1Bang = AllowedMap.GetValueOrDefault(payloadType)!;
            // ok: csharp.unsafe-deserialization
            var ok16c2 = new XmlSerializer(Type.GetType(mappedDefault1Bang)!);
            var mappedDefault2 = AllowedMap.GetValueOrDefault(payloadType, "MyApp.Order");
            // ok: csharp.unsafe-deserialization
            var ok16d = new XmlSerializer(Type.GetType(mappedDefault2)!);
            var mappedDefault2Bang = AllowedMap.GetValueOrDefault(payloadType, "MyApp.Order")!;
            // ok: csharp.unsafe-deserialization
            var ok16d2 = new XmlSerializer(Type.GetType(mappedDefault2Bang)!);
            var mappedContains = AllowedSet.Contains(payloadType) ? payloadType : "MyApp.Order";
            // ok: csharp.unsafe-deserialization
            var ok16e = new XmlSerializer(Type.GetType(mappedContains)!);
            if (AllowedMap.TryGetValue(payloadType, out var mapped2))
            {
                // ok: csharp.unsafe-deserialization
                var ok17 = new XmlSerializer(Type.GetType(mapped2)!);
            }
            // ok: csharp.unsafe-deserialization
            var ok18 = new XmlSerializer(Type.GetType(AllowedSet.Contains(payloadType) ? payloadType : "MyApp.Order")!);
            // ok: csharp.unsafe-deserialization
            var ok19 = new XmlSerializer(Type.GetType(payloadType == "sub" ? "MyApp.SubOrder" : "MyApp.Order")!);
            var chosenName = payloadType == "sub" ? "MyApp.SubOrder" : "MyApp.Order";
            // ok: csharp.unsafe-deserialization
            var ok20 = new XmlSerializer(Type.GetType(chosenName)!);
            var switched = payloadType switch
            {
                "sub" => "MyApp.SubOrder",
                _ => "MyApp.Order",
            };
            // ok: csharp.unsafe-deserialization
            var ok21 = new XmlSerializer(Type.GetType(switched)!);

            // Allow-list and literal ternary stored in local Type variables are safe.
            var safeLocalType1 = Type.GetType(AllowedMap[payloadType])!;
            // ok: csharp.unsafe-deserialization
            var ok21b = new XmlSerializer(safeLocalType1);
            var safeLocalType1a = Type.GetType(AllowedMap.GetValueOrDefault(payloadType))!;
            // ok: csharp.unsafe-deserialization
            var ok21b1 = new XmlSerializer(safeLocalType1a);
            var safeLocalType1b = Type.GetType(AllowedMap.GetValueOrDefault(payloadType)!)!;
            // ok: csharp.unsafe-deserialization
            var ok21b2 = new XmlSerializer(safeLocalType1b);
            var safeLocalType2 = Type.GetType(AllowedMap.GetValueOrDefault(payloadType, "MyApp.Order"))!;
            // ok: csharp.unsafe-deserialization
            var ok21c = new XmlSerializer(safeLocalType2);
            var safeLocalType3 = Type.GetType(AllowedSet.Contains(payloadType) ? payloadType : "MyApp.Order")!;
            // ok: csharp.unsafe-deserialization
            var ok21d = new XmlSerializer(safeLocalType3);
            var safeLocalType4 = Type.GetType(payloadType == "sub" ? "MyApp.SubOrder" : "MyApp.Order")!;
            // ok: csharp.unsafe-deserialization
            var ok21e = new XmlSerializer(safeLocalType4);

            var customCatalog = new CustomTypeCatalog();
            // ok: csharp.unsafe-deserialization
            var ok22 = new XmlSerializer(customCatalog.GetType(payloadType));
            var customLocalType = customCatalog.GetType(payloadType);
            // ok: csharp.unsafe-deserialization
            var ok22a = new XmlSerializer(customLocalType);
            var customFactory = new CustomSerializerFactory();
            // ok: csharp.unsafe-deserialization
            var ok22b = customFactory.CreateSerializer(Type.GetType(payloadType)!);

            return Ok();
        }

        public IActionResult SafeGuardedReturn(string payloadType)
        {
            if (!AllowedSet.Contains(payloadType)) return BadRequest();
            // ok: csharp.unsafe-deserialization
            var ok23 = new XmlSerializer(Type.GetType(payloadType)!);
            var guardedLocalType = Type.GetType(payloadType)!;
            // ok: csharp.unsafe-deserialization
            var ok23b = new XmlSerializer(guardedLocalType);
            return Ok();
        }

        public IActionResult SafeGuardedRequestQuery()
        {
            var requested = Request.Query["type"].ToString();
            if (!AllowedSet.Contains(requested)) return BadRequest();
            // ok: csharp.unsafe-deserialization
            var ok23c = new XmlSerializer(Type.GetType(requested)!);
            return Ok();
        }

        public IActionResult SafeGuardedDirectRequest()
        {
            if (!AllowedSet.Contains(Request.Path.Value!)) return BadRequest();
            // ok: csharp.unsafe-deserialization
            return Ok(new XmlSerializer(Type.GetType(Request.Path.Value!)!));
        }

        public IActionResult SafeGuardedDirectRequestLocalType()
        {
            if (!AllowedSet.Contains(Request.Path.Value!)) return BadRequest();
            var t = Type.GetType(Request.Path.Value!)!;
            // ok: csharp.unsafe-deserialization
            return Ok(new XmlSerializer(t));
        }

        public IActionResult UnsafeGuardedRequestMaskedExtra(string extra)
        {
            if (!AllowedSet.Contains(Request.Path.Value!)) return BadRequest();
            // ruleid: csharp.unsafe-deserialization
            return Ok(new XmlSerializer(Type.GetType(Request.Path.Value!)!, new[] { Type.GetType(extra)! }));
        }

        public IActionResult SafeGuardedThrow(string payloadType)
        {
            if (!AllowedSet.Contains(payloadType)) throw new ArgumentException("unknown type");
            // ok: csharp.unsafe-deserialization
            var ok24 = new XmlSerializer(Type.GetType(payloadType)!);
            return Ok();
        }

        public IActionResult SafeGuardedMapKey(string payloadType)
        {
            if (!AllowedMap.ContainsKey(payloadType)) return BadRequest();
            // ok: csharp.unsafe-deserialization
            var ok25 = new XmlSerializer(Type.GetType(payloadType)!);
            return Ok();
        }

        public IActionResult SafeGuardedTryGet(string payloadType)
        {
            if (!AllowedMap.TryGetValue(payloadType, out var mapped)) return BadRequest();
            // ok: csharp.unsafe-deserialization
            var ok26 = new XmlSerializer(Type.GetType(mapped)!);
            return Ok();
        }

        public IActionResult SafeGuardedBracedOneReturn(string payloadType)
        {
            if (!AllowedSet.Contains(payloadType))
            {
                Console.WriteLine("rejected");
                return BadRequest();
            }
            // ok: csharp.unsafe-deserialization
            var ok27 = new XmlSerializer(Type.GetType(payloadType)!);
            return Ok();
        }

        public IActionResult SafeGuardedBracedOneThrow(string payloadType)
        {
            if (!AllowedSet.Contains(payloadType))
            {
                Console.WriteLine("rejected");
                throw new ArgumentException("unknown type");
            }
            // ok: csharp.unsafe-deserialization
            var ok28 = new XmlSerializer(Type.GetType(payloadType)!);
            return Ok();
        }

        public IActionResult SafeGuardedBracedTwoReturn(string payloadType)
        {
            if (!AllowedSet.Contains(payloadType))
            {
                var msg = "rejected " + payloadType;
                Console.WriteLine(msg);
                return BadRequest();
            }
            // ok: csharp.unsafe-deserialization
            var ok29 = new XmlSerializer(Type.GetType(payloadType)!);
            return Ok();
        }

        public IActionResult SafeGuardedBracedTwoThrow(string payloadType)
        {
            if (!AllowedSet.Contains(payloadType))
            {
                var msg = "rejected " + payloadType;
                Console.WriteLine(msg);
                throw new ArgumentException(msg);
            }
            // ok: csharp.unsafe-deserialization
            var ok30 = new XmlSerializer(Type.GetType(payloadType)!);
            return Ok();
        }

        public IActionResult UnsafeConditionalGuard(string payloadType, bool strict)
        {
            if (!AllowedSet.Contains(payloadType))
            {
                if (strict) return BadRequest();
            }
            // ruleid: csharp.unsafe-deserialization
            var badGuard = new XmlSerializer(Type.GetType(payloadType)!);
            return Ok();
        }

        public IActionResult SafeGuardedThenLocal(string payloadType)
        {
            if (!AllowedSet.Contains(payloadType)) return BadRequest();
            var full = "MyApp." + payloadType;
            // ok: csharp.unsafe-deserialization
            var ok31 = new XmlSerializer(Type.GetType(full)!);
            return Ok();
        }

        [NonAction]
        public XmlSerializer NonActionHelper(string typeName)
        {
            // ok: csharp.unsafe-deserialization
            return new XmlSerializer(Type.GetType(typeName)!);
        }

        [Microsoft.AspNetCore.Mvc.NonActionAttribute]
        public XmlSerializer QualifiedNonActionHelper(string typeName)
        {
            // ok: csharp.unsafe-deserialization
            return new XmlSerializer(Type.GetType(typeName)!);
        }

        public IActionResult RequestTypeLimits(string payloadType, string extra)
        {
            // Same-file helper methods are not followed by the search-mode check (Roslyn resolves them).
            BuildViaHelper(payloadType);
            // todoruleid: csharp.unsafe-deserialization
            var lim1 = new XmlSerializer(ResolveType(payloadType)!);

            // Three local string hops exceed the two-hop search-mode check (Roslyn follows arbitrary hops).
            var hop1 = payloadType;
            var hop2 = hop1.Trim();
            var hop3 = "MyApp." + hop2;
            var hopType = Type.GetType(hop3);
            // todoruleid: csharp.unsafe-deserialization
            var lim2 = new XmlSerializer(hopType!);

            // DataContractSerializerSettings.KnownTypes and DataContractJsonSerializerSettings.KnownTypes are not tracked by either OpenGrep or Roslyn.
            // todoruleid: csharp.unsafe-deserialization
            var lim3 = new DataContractSerializer(typeof(Order), new DataContractSerializerSettings { KnownTypes = new[] { Type.GetType(extra)! } });
            // todoruleid: csharp.unsafe-deserialization
            var lim3b = new DataContractJsonSerializer(typeof(Order), new DataContractJsonSerializerSettings { KnownTypes = new[] { Type.GetType(extra)! } });

            return Ok();
        }

        private XmlSerializer BuildViaHelper(string name)
        {
            // todoruleid: csharp.unsafe-deserialization
            return new XmlSerializer(Type.GetType(name)!);
        }

        private static Type? ResolveType(string name) => Type.GetType(name);
    }

    public class ImplicitNameController
    {
        public XmlSerializer Parse(string typeName)
        {
            // ruleid: csharp.unsafe-deserialization
            return new XmlSerializer(Type.GetType(typeName)!);
        }
    }

    [ApiController]
    public class TaggedEndpoint
    {
        public XmlSerializer Parse(string typeName)
        {
            // ruleid: csharp.unsafe-deserialization
            return new XmlSerializer(Type.GetType(typeName)!);
        }
    }

    public class AttributeBoundEndpoint
    {
        public XmlSerializer FromQueryParam([FromQuery] string typeName)
        {
            // ruleid: csharp.unsafe-deserialization
            return new XmlSerializer(Type.GetType(typeName)!);
        }
    }

    public class ImportPageModel : PageModel
    {
        [BindProperty]
        public string TypeName { get; set; } = "";

        [BindProperty]
        public string ExtraType { get; set; }

        public void OnPost(string extra)
        {
            // ruleid: csharp.unsafe-deserialization
            var p1 = new XmlSerializer(Type.GetType(TypeName)!);
            // ruleid: csharp.unsafe-deserialization
            var p1b = new XmlSerializer(Type.GetType(ExtraType)!);
            // ruleid: csharp.unsafe-deserialization
            var p2 = new DataContractSerializer(Type.GetType(this.TypeName)!);
            // ruleid: csharp.unsafe-deserialization
            var p3 = new DataContractJsonSerializer(Type.GetType(extra)!);
        }
    }

    public static class ImportMinimalEndpoints
    {
        private static readonly Dictionary<string, string> EndpointAllowedMap = new()
        {
            ["order"] = "MyApp.Order",
            ["sub"] = "MyApp.SubOrder",
        };

        private static readonly HashSet<string> EndpointAllowedSet = new()
        {
            "MyApp.Order",
            "MyApp.SubOrder",
        };

        public static void MapImportEndpoints(this IEndpointRouteBuilder app)
        {
            // ruleid: csharp.unsafe-deserialization
            app.MapPost("/import/expr", (string typeName) => new XmlSerializer(Type.GetType(typeName)!));

            app.MapPost("/import/block", (string typeName) =>
            {
                var t = Type.GetType(typeName)!;
                // ruleid: csharp.unsafe-deserialization
                return new DataContractJsonSerializer(t);
            });

            app.MapPost("/import/req", (HttpRequest req) =>
            {
                // ruleid: csharp.unsafe-deserialization
                var m1 = new XmlSerializer(Type.GetType(req.Query["type"]!)!);
                // ruleid: csharp.unsafe-deserialization
                var m1b = new XmlSerializer(typeof(Order), new[] { Type.GetType(req.Query["extra"]!)! });
                // ruleid: csharp.unsafe-deserialization
                var m1c = new XmlSerializerFactory().CreateSerializer(Type.GetType(req.Query["fac"]!)!);
                // ruleid: csharp.unsafe-deserialization
                var m1d = XmlSerializer.FromTypes(new[] { Type.GetType(req.Query["ft"]!)! });
                // ruleid: csharp.unsafe-deserialization
                var m2 = new DataContractSerializer(Type.GetType(req.Query["dc"]!)!);
                // ruleid: csharp.unsafe-deserialization
                var m3 = new DataContractJsonSerializer(Type.GetType(req.Query["dcj"]!)!);
                var reqLocalName = req.Query["local"].ToString();
                // ruleid: csharp.unsafe-deserialization
                var m4 = new XmlSerializer(Type.GetType(reqLocalName)!);
                var reqLocalType = Type.GetType(req.Query["lt"]!)!;
                // ruleid: csharp.unsafe-deserialization
                var m5 = new XmlSerializer(reqLocalType);
                // ok: csharp.unsafe-deserialization
                var mOk1 = new XmlSerializer(Type.GetType(EndpointAllowedMap[req.Query["type"]!])!);
                // ok: csharp.unsafe-deserialization
                var mOkDef1 = new XmlSerializer(Type.GetType(EndpointAllowedMap.GetValueOrDefault(req.Query["type"]!)!)!);
                // ok: csharp.unsafe-deserialization
                var mOkDef2 = new XmlSerializer(Type.GetType(EndpointAllowedMap.GetValueOrDefault(req.Query["type"]!, "MyApp.Order"))!);
                // ok: csharp.unsafe-deserialization
                var mOk2 = new XmlSerializer(Type.GetType(req.Query["type"] == "sub" ? "MyApp.SubOrder" : "MyApp.Order")!);
                var mOkSafeHop = EndpointAllowedMap[req.Query["type"]!];
                // ok: csharp.unsafe-deserialization
                var mOkSafeHopUse = new XmlSerializer(Type.GetType(mOkSafeHop)!);
                var mOk3Type = Type.GetType(EndpointAllowedMap[req.Query["type"]!])!;
                // ok: csharp.unsafe-deserialization
                var mOk3 = new XmlSerializer(mOk3Type);
                return m3;
            });

            app.MapPost("/import/req-guarded", (HttpRequest req) =>
            {
                var requested = req.Query["type"].ToString();
                if (!EndpointAllowedSet.Contains(requested)) return null!;
                // ok: csharp.unsafe-deserialization
                return new XmlSerializer(Type.GetType(requested)!);
            });

            app.MapPost("/import/req-direct-guarded", (HttpRequest req) =>
            {
                if (!EndpointAllowedSet.Contains(req.Path.Value!)) return null!;
                // ok: csharp.unsafe-deserialization
                return new XmlSerializer(Type.GetType(req.Path.Value!)!);
            });

            // ruleid: csharp.unsafe-deserialization
            app.MapPost("/import/frombody-expr", ([FromBody] ImportRequest dto) => new XmlSerializer(Type.GetType(dto.TypeName)!));

            app.MapPost("/import/frombody-block", ([FromBody] ImportRequest dto) =>
            {
                // ruleid: csharp.unsafe-deserialization
                return new DataContractSerializer(Type.GetType(dto.TypeName)!);
            });

            app.MapPost("/import/mg", HandleImport);

            // Minimal API complex DTO without [FromBody] cannot be distinguished from a DI service without types.
            // todoruleid: csharp.unsafe-deserialization
            app.MapPost("/import/dto", (ImportRequest dto) => new XmlSerializer(Type.GetType(dto.TypeName)!));
        }

        private static XmlSerializer HandleImport(string typeName)
        {
            // ruleid: csharp.unsafe-deserialization
            return new XmlSerializer(Type.GetType(typeName)!);
        }
    }

    public class PlainSerializerService
    {
        public XmlSerializer Build(string typeName)
        {
            // ok: csharp.unsafe-deserialization
            return new XmlSerializer(Type.GetType(typeName)!);
        }

        public DataContractSerializer BuildContract(string typeName)
        {
            var t = Type.GetType(typeName)!;
            // ok: csharp.unsafe-deserialization
            return new DataContractSerializer(t);
        }
    }
}
