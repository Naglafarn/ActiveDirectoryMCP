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
    /// Reads <see cref="GuardOptions"/> from the configuration files only: %APPDATA%\ActiveDirectoryMCP\config.json when it has a Guard section,
    /// otherwise appsettings.json in <paramref name="contentRoot"/>. The section is taken whole from one file: layered JSON files would merge lists
    /// such as WriteScope by index, so a shorter list in config.json would keep entries of appsettings.json. ADMCP__* environment variables are
    /// deliberately ignored, so an MCP client configuration cannot turn the guard off.
    /// </summary>
    public static GuardOptions LoadOptions(string contentRoot)
    {
        var userFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ActiveDirectoryMCP", "config.json");
        return Read(userFile) ?? Read(Path.Combine(contentRoot, "appsettings.json")) ?? new GuardOptions();

        static GuardOptions? Read(string file)
        {
            var section = new ConfigurationBuilder().AddJsonFile(file, optional: true, reloadOnChange: false).Build().GetSection(GuardOptions.SectionName);
            return section.Exists() ? section.Get<GuardOptions>() ?? new GuardOptions() : null;
        }
    }

    /// <summary>Decorates the registered writers when the server runs in ReadWrite mode and the guard is enabled.</summary>
    public static GuardPolicy AddGuard(this IServiceCollection services, ActiveDirectoryMcpOptions options, GuardOptions guard)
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

    /// <summary>
    /// Moves the registration of <typeparamref name="T"/> to a keyed registration and returns a resolver for it. The container still creates
    /// and disposes the original (the PowerShell runspace executor is IDisposable).
    /// </summary>
    private static Func<IServiceProvider, T> Take<T>(IServiceCollection services)
        where T : class
    {
        var key = "guard-inner:" + typeof(T).FullName;
        var descriptor = services.Last(d => d.ServiceType == typeof(T) && !d.IsKeyedService);
        services.Remove(descriptor);
        services.Add(descriptor switch
        {
            { ImplementationInstance: { } i } => new ServiceDescriptor(typeof(T), key, i),
            { ImplementationFactory: { } f } => new ServiceDescriptor(typeof(T), key, (sp, _) => f(sp), descriptor.Lifetime),
            { ImplementationType: { } t } => new ServiceDescriptor(typeof(T), key, t, descriptor.Lifetime),
            _ => throw new InvalidOperationException($"Cannot decorate {typeof(T).Name}."),
        });
        return sp => sp.GetRequiredKeyedService<T>(key);
    }
}
