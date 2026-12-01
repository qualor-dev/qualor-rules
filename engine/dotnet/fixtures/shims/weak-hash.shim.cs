// Shim for the engine harness: weak-hash
// .NET Framework CNG hash types (System.Core) that are not in the .NET 8 reference assemblies.
namespace System.Security.Cryptography
{
    public sealed class MD5Cng : MD5
    {
        public override void Initialize() { }
        protected override void HashCore(byte[] array, int ibStart, int cbSize) { }
        protected override byte[] HashFinal() => System.Array.Empty<byte>();
    }

    public sealed class SHA1Cng : SHA1
    {
        public override void Initialize() { }
        protected override void HashCore(byte[] array, int ibStart, int cbSize) { }
        protected override byte[] HashFinal() => System.Array.Empty<byte>();
    }
}
