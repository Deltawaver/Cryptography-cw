namespace CryptoCoursework.Server.Storage;

internal sealed record StoredFile(string Name, string Path, long SizeBytes)
{
    public static StoredFile FromName(string name, long sizeBytes) => new(name, "/" + name, sizeBytes);
}

internal sealed class FileStore(StorageRoot root)
{
    private const string FilePrefix = "file-";
    private readonly string directory = Path.Combine(root.DirectoryPath, "files");

    public StoredFile[] List(Guid userId)
    {
        var userDirectory = new DirectoryInfo(GetDirectory(userId));
        if (!userDirectory.Exists)
        {
            return [];
        }

        return userDirectory.EnumerateFiles($"{FilePrefix}*")
            .Select(file => StoredFile.FromName(file.Name[FilePrefix.Length..], file.Length))
            .OrderBy(file => file.Name, StringComparer.Ordinal)
            .ToArray();
    }

    public async Task<StoredFile?> TryAddAsync(Guid userId, string name, Stream content,
        CancellationToken cancellationToken)
    {
        string userDirectory = GetDirectory(userId);
        Directory.CreateDirectory(userDirectory);
        string destination = GetFilePath(userId, name);
        if (File.Exists(destination))
        {
            return null;
        }

        string temporary = Path.Combine(userDirectory, $".upload-{Guid.NewGuid():N}.tmp");
        bool ownsTemporary = false;
        try
        {
            long length;
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                bufferSize: 65536, useAsync: true))
            {
                ownsTemporary = true;
                await content.CopyToAsync(output, cancellationToken);
                length = output.Position;
            }

            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                File.Move(temporary, destination);
            }
            catch (IOException) when (File.Exists(destination))
            {
                return null;
            }

            ownsTemporary = false;
            return StoredFile.FromName(name, length);
        }
        finally
        {
            if (ownsTemporary)
            {
                File.Delete(temporary);
            }
        }
    }

    public FileStream? TryOpen(Guid userId, string name)
    {
        try
        {
            return new FileStream(GetFilePath(userId, name), FileMode.Open, FileAccess.Read,
                FileShare.Read | FileShare.Delete, bufferSize: 65536, useAsync: true);
        }
        catch (IOException error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }

    public void Delete(Guid userId, string name)
    {
        try
        {
            File.Delete(GetFilePath(userId, name));
        }
        catch (DirectoryNotFoundException)
        {
            // A missing directory also means the file is already absent.
        }
    }

    private string GetDirectory(Guid userId) => Path.Combine(directory, userId.ToString("N"));

    private string GetFilePath(Guid userId, string name) => Path.Combine(GetDirectory(userId), FilePrefix + name);
}
