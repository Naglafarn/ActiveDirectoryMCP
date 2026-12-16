using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Core.Guard;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Server.Edit;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace ActiveDirectoryMCP.Server.Guard;

/// <summary>Wires the guard around the four write paths (fork extension). The only change to upstream code is one call in Program.cs.</summary>
public static class GuardSetup
{
    /// <summary>
    /// Reads <see cref="GuardOptions"/> from the configuration files only: appsettings.json in <paramref name="contentRoot"/> and
    /// %APPDATA%\ActiveDirectoryMCP\config.json. ADMCP__* environment variables are deliberately ignored, so an MCP client
    /// configuration cannot turn the guard off.
    /// </summary>
    public static GuardOptions LoadOptions(string contentRoot)
    {
        var configuration = new ConfigurationBuilder()
            .AddJsonFile(Path.Combine(contentRoot, "appsettings.json"), optional: true, reloadOnChange: false)
            .AddJsonFile(
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ActiveDirectoryMCP", "config.json"),
                optional: true,
                reloadOnChange: false)
            .Build();
        return configuration.GetSection(GuardOptions.SectionName).Get<GuardOptions>() ?? new GuardOptions();
    }

    /// <summary>Decorates the registered writers when the server runs in ReadWrite mode and the guard is enabled.</summary>
    public static GuardPolicy? AddGuard(this IServiceCollection services, ActiveDirectoryMcpOptions options, GuardOptions guard)
    {
        var policy = new GuardPolicy(guard);
        services.AddSingleton(policy);
        if (options.Mode != ServerMode.ReadWrite || !guard.Enabled)
        {
            return policy;
        }

        var rawExecutor = Take<IAdCommandExecutor>(services);
        var rawSd = Take<ISecurityDescriptorAccess>(services);
        var rawCa = Take<ICaAdministration>(services);
        var rawGpo = Take<IGpoFiles>(services);

        services.AddSingleton(sp => new GuardInspector(rawExecutor(sp), policy));
        services.AddSingleton<IAdCommandExecutor>(sp => new GuardedAdCommandExecutor(rawExecutor(sp), policy, sp.GetRequiredService<GuardInspector>()));
        services.AddSingleton<ISecurityDescriptorAccess>(sp => new GuardedSecurityDescriptorAccess(rawSd(sp), policy, sp.GetRequiredService<GuardInspector>()));
        services.AddSingleton<ICaAdministration>(sp => new GuardedCaAdministration(rawCa(sp), policy));
        services.AddSingleton<IGpoFiles>(sp => new GuardedGpoFiles(rawGpo(sp), policy, sp.GetRequiredService<GuardInspector>()));
        return policy;
    }

    /// <summary>Removes the registration of <typeparamref name="T"/> and returns a factory for one shared instance of the original.</summary>
    private static Func<IServiceProvider, T> Take<T>(IServiceCollection services)
        where T : class
    {
        var descriptor = services.Last(d => d.ServiceType == typeof(T));
        services.Remove(descriptor);
        T? instance = null;
        var gate = new object();
        return sp =>
        {
            lock (gate)
            {
                return instance ??= descriptor switch
                {
                    { ImplementationInstance: T i } => i,
                    { ImplementationFactory: { } f } => (T)f(sp),
                    { ImplementationType: { } t } => (T)ActivatorUtilities.CreateInstance(sp, t),
                    _ => throw new InvalidOperationException($"Cannot decorate {typeof(T).Name}."),
                };
            }
        };
    }
}
