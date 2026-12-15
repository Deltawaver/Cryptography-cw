using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

namespace CryptoCoursework.Server.Auth;

internal sealed record Credentials(string? Login, string? Password);

internal static class AuthEndpoints
{
    public static void MapAuthEndpoints(this WebApplication app)
    {
        var auth = app.MapGroup("/auth");
        auth.MapPost("/register", RegisterAsync);
        auth.MapPost("/login", LoginAsync);
        auth.MapGet("/me", (ClaimsPrincipal user) => Results.Ok(new
        {
            id = user.FindFirstValue(ClaimTypes.NameIdentifier),
            login = user.Identity!.Name
        })).RequireAuthorization();
    }

    private static async Task<IResult> RegisterAsync(Credentials credentials, UserStore users,
        IPasswordHasher<string> passwords, CancellationToken cancellationToken)
    {
        if (credentials.Login is not { Length: >= 3 and <= 32 } login
            || !login.All(IsLoginCharacter)
            || credentials.Password is not { Length: >= 12 and <= 128 } password)
        {
            return Results.BadRequest(new
            {
                error = "Use a login of 3–32 ASCII letters, digits, dots, hyphens or underscores, and a password of 12–128 characters."
            });
        }

        var user = new UserAccount(Guid.NewGuid(), login, passwords.HashPassword(login, password));
        if (!await users.TryAddAsync(user, cancellationToken))
        {
            return Results.Conflict(new { error = "This login is already registered." });
        }

        return Results.Created("/auth/me", new { user.Id, user.Login });
    }

    private static bool IsLoginCharacter(char character) =>
        char.IsAsciiLetterOrDigit(character) || character is '_' or '-' or '.';

    private static async Task<IResult> LoginAsync(Credentials credentials, UserStore users, SessionStore sessions,
        IPasswordHasher<string> passwords, HttpResponse response, CancellationToken cancellationToken)
    {
        if (credentials.Login is not { Length: >= 3 and <= 32 } login
            || !login.All(IsLoginCharacter)
            || credentials.Password is not { Length: >= 12 and <= 128 } password)
        {
            return Results.Unauthorized();
        }

        UserAccount? user = await users.FindAsync(login, cancellationToken);
        if (user is null || passwords.VerifyHashedPassword(user.Login, user.PasswordHash, password)
            == PasswordVerificationResult.Failed)
        {
            return Results.Unauthorized();
        }

        response.Headers.CacheControl = "no-store";
        return Results.Ok(sessions.Issue(user));
    }
}
