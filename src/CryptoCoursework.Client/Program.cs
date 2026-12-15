using System.Text;
using CryptoCoursework.Client;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

string address = args.Length == 0 ? "http://127.0.0.1:5080" : args[0];
if (args.Length > 1 || !Uri.TryCreate(address, UriKind.Absolute, out Uri? server)
    || (server.Scheme != Uri.UriSchemeHttps && !(server.Scheme == Uri.UriSchemeHttp && server.IsLoopback))
    || server.UserInfo.Length != 0 || server.AbsolutePath != "/" || server.Query.Length != 0
    || server.Fragment.Length != 0)
{
    Console.Error.WriteLine("Укажите адрес сервера, например http://127.0.0.1:5080. Для удалённого сервера нужен HTTPS.");
    return 1;
}

using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
{
    BaseAddress = server,
    Timeout = TimeSpan.FromMinutes(2)
};

Console.WriteLine($"CryptoCoursework • вариант 33 • сервер {server}");
await new ConsoleMenu(new ServerApi(client)).RunAsync();
return 0;
