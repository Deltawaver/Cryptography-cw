using System.Security.Cryptography;
using Microsoft.Extensions.Caching.Memory;

namespace CryptoCoursework.Server.Auth;

internal sealed record SessionIdentity(Guid UserId, string Login);
internal sealed record SessionToken(string Token, DateTimeOffset ExpiresAt);

internal sealed class SessionStore(IMemoryCache cache)
{
    public SessionToken Issue(UserAccount account)
    {
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var expiresAt = DateTimeOffset.UtcNow.AddHours(8);
        cache.Set(token, new SessionIdentity(account.Id, account.Login), expiresAt);
        return new SessionToken(token, expiresAt);
    }

    public SessionIdentity? Find(string token) =>
        token.Length == 64 ? cache.Get<SessionIdentity>(token) : null;
}
