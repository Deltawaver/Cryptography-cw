using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CryptoCoursework.Server.Auth;

internal sealed record UserAccount(Guid Id, string Login, string PasswordHash);

internal sealed class UserStore
{
    private readonly string directory;

    public UserStore(IConfiguration configuration, IWebHostEnvironment environment)
    {
        string root = configuration["Storage:Root"] ?? "App_Data";
        directory = Path.Combine(Path.GetFullPath(root, environment.ContentRootPath), "users");
        Directory.CreateDirectory(directory);
    }

    public async Task<UserAccount?> FindAsync(string login, CancellationToken cancellationToken)
    {
        try
        {
            string json = await File.ReadAllTextAsync(GetPath(login), cancellationToken);
            return JsonSerializer.Deserialize<UserAccount>(json)
                ?? throw new InvalidDataException("The stored user record is empty.");
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    public async Task<bool> TryAddAsync(UserAccount account, CancellationToken cancellationToken)
    {
        string destination = GetPath(account.Login);
        string temporary = Path.Combine(directory, $"{Guid.NewGuid():N}.tmp");
        try
        {
            await using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                bufferSize: 4096, useAsync: true))
            {
                await JsonSerializer.SerializeAsync(file, account, cancellationToken: cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();
            // The move publishes the complete record and fails if a concurrent request registered this login.
            File.Move(temporary, destination);
            return true;
        }
        catch (IOException) when (File.Exists(destination))
        {
            return false;
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private string GetPath(string login)
    {
        byte[] loginHash = SHA256.HashData(Encoding.UTF8.GetBytes(login.ToUpperInvariant()));
        return Path.Combine(directory, $"{Convert.ToHexString(loginHash)}.json");
    }
}
