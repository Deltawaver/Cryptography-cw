namespace CryptoCoursework.Server.Storage;

internal sealed class StorageRoot(IConfiguration configuration, IWebHostEnvironment environment)
{
    public string DirectoryPath { get; } = Path.GetFullPath(
        configuration["Storage:Root"] ?? "App_Data", environment.ContentRootPath);
}
