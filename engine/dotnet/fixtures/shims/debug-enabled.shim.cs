// Shim for the engine harness: debug-enabled
// Microsoft.AspNetCore.Diagnostics.EntityFrameworkCore (separate NuGet package) is not in FixtureReferences.All.
using System;

namespace Microsoft.AspNetCore.Builder
{
    public sealed class MigrationsEndPointOptions
    {
        public string Path { get; set; } = "/ApplyDatabaseMigrations";
    }

    public sealed class DatabaseErrorPageOptions
    {
        public string MigrationsEndPointPath { get; set; } = "/ApplyDatabaseMigrations";
    }

    public static class MigrationsEndPointExtensions
    {
        public static IApplicationBuilder UseMigrationsEndPoint(this IApplicationBuilder app) => app;
        public static IApplicationBuilder UseMigrationsEndPoint(this IApplicationBuilder app, MigrationsEndPointOptions options) => app;
    }

    public static class DatabaseErrorPageExtensions
    {
        [Obsolete("This is obsolete and will be removed in a future version.")]
        public static IApplicationBuilder UseDatabaseErrorPage(this IApplicationBuilder app) => app;

        [Obsolete("This is obsolete and will be removed in a future version.")]
        public static IApplicationBuilder UseDatabaseErrorPage(this IApplicationBuilder app, DatabaseErrorPageOptions options) => app;
    }
}
