using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;

namespace CryptoCoursework.Client;

internal sealed record Credentials(string Login, string Password);
internal sealed record ServerFile(string Name, string Path, long SizeBytes);
internal sealed record LoginResponse(string Token);

internal sealed class ServerApi(HttpClient client)
{
    private const string BinaryContentType = "application/octet-stream";

    public bool IsSignedIn => client.DefaultRequestHeaders.Authorization is not null;

    public async Task RegisterAsync(Credentials credentials)
    {
        using HttpResponseMessage response = await client.PostAsJsonAsync("auth/register", credentials);
        response.EnsureSuccessStatusCode();
    }

    public async Task LoginAsync(Credentials credentials)
    {
        SignOut();
        using HttpResponseMessage response = await client.PostAsJsonAsync("auth/login", credentials);
        response.EnsureSuccessStatusCode();
        LoginResponse? session = await response.Content.ReadFromJsonAsync<LoginResponse>();
        if (string.IsNullOrWhiteSpace(session?.Token))
        {
            throw new InvalidDataException("Сервер не вернул токен.");
        }

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", session.Token);
    }

    public async Task<ServerFile[]> ListAsync()
    {
        using HttpResponseMessage response = await client.GetAsync("files");
        CheckFileResponse(response);
        return await response.Content.ReadFromJsonAsync<ServerFile[]>()
            ?? throw new InvalidDataException("Сервер не вернул список файлов.");
    }

    public async Task UploadAsync(string name, string encryptedPath, CancellationToken cancellationToken)
    {
        await using FileStream input = OpenFile(encryptedPath, FileMode.Open, FileAccess.Read);
        using var content = new StreamContent(input);
        content.Headers.ContentType = new MediaTypeHeaderValue(BinaryContentType);
        using HttpResponseMessage response = await client.PutAsync(FileAddress(name), content, cancellationToken);
        CheckFileResponse(response);
    }

    public async Task DownloadAsync(string name, string encryptedPath, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(client.Timeout);
        using HttpResponseMessage response = await client.GetAsync(FileAddress(name),
            HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        CheckFileResponse(response);

        await using FileStream output = OpenFile(encryptedPath, FileMode.CreateNew, FileAccess.Write);
        await response.Content.CopyToAsync(output, timeout.Token);
    }

    public async Task DeleteAsync(string name)
    {
        using HttpResponseMessage response = await client.DeleteAsync(FileAddress(name));
        CheckFileResponse(response);
    }

    private void SignOut() => client.DefaultRequestHeaders.Authorization = null;

    private void CheckFileResponse(HttpResponseMessage response)
    {
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            SignOut();
        }

        response.EnsureSuccessStatusCode();
    }

    private static string FileAddress(string name)
    {
        if (name is "" or "." or ".." || name.Contains('/') || name.Contains('\\'))
        {
            throw new ArgumentException("Введите имя файла без папок.");
        }

        return "files/" + Uri.EscapeDataString(name);
    }

    private static FileStream OpenFile(string path, FileMode mode, FileAccess access) =>
        new(path, mode, access, access == FileAccess.Read ? FileShare.Read : FileShare.None,
            bufferSize: 65536, useAsync: true);
}
