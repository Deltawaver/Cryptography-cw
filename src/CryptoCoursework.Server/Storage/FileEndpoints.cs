using System.Security.Claims;
using System.Text;

namespace CryptoCoursework.Server.Storage;

internal static class FileEndpoints
{
    private const string BinaryContentType = "application/octet-stream";
    private const string InvalidNameMessage = "Use one file name without directory separators or reserved characters.";

    public static void MapFileEndpoints(this WebApplication app)
    {
        var files = app.MapGroup("/files").RequireAuthorization();
        files.MapGet("", (ClaimsPrincipal user, FileStore store) => Results.Ok(store.List(GetUserId(user))));
        files.MapPut("/{name}", UploadAsync);
        files.MapGet("/{name}", Download);
        files.MapDelete("/{name}", Delete);
    }

    private static async Task<IResult> UploadAsync(string name, ClaimsPrincipal user, HttpRequest request,
        FileStore store, CancellationToken cancellationToken)
    {
        if (!IsValidName(name))
        {
            return InvalidName();
        }

        if (string.Equals(request.ContentType, BinaryContentType,
            StringComparison.OrdinalIgnoreCase))
        {
            StoredFile? file = await store.TryAddAsync(GetUserId(user), name, request.Body, cancellationToken);
            return file is null
                ? Results.Conflict(new { error = "A file with this name already exists." })
                : Results.Created($"/files/{Uri.EscapeDataString(file.Name)}", file);
        }

        return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
    }

    private static IResult Download(string name, ClaimsPrincipal user, FileStore store)
    {
        if (!IsValidName(name))
        {
            return InvalidName();
        }

        FileStream? stream = store.TryOpen(GetUserId(user), name);
        return stream is null ? Results.NotFound() : Results.File(stream, BinaryContentType, fileDownloadName: name);
    }

    private static IResult Delete(string name, ClaimsPrincipal user, FileStore store)
    {
        if (!IsValidName(name))
        {
            return InvalidName();
        }

        store.Delete(GetUserId(user), name);
        return Results.NoContent();
    }

    private static IResult InvalidName() => Results.BadRequest(new { error = InvalidNameMessage });

    private static Guid GetUserId(ClaimsPrincipal user) => Guid.Parse(user.FindFirstValue(ClaimTypes.NameIdentifier)!);

    private static bool IsValidName(string name)
    {
        return name.Length > 0
            && !char.IsWhiteSpace(name[0])
            && !char.IsWhiteSpace(name[^1])
            && name[^1] != '.'
            && name.AsSpan().IndexOfAny("<>:\"/\\|?*") < 0
            && !name.Any(char.IsControl)
            && Encoding.UTF8.GetByteCount(name) <= 240;
    }
}
