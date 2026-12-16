using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CryptoCoursework.Cryptography;

namespace CryptoCoursework.Client;

internal sealed class ConsoleMenu(ServerApi api)
{
    private const string Menu = """
        1. Зарегистрироваться
        2. Войти
        3. Посмотреть мои файлы
        4. Загрузить файл
        5. Скачать файл
        6. Удалить файл
        7. Сгенерировать ключ файла
        0. Выйти
        """;

    public async Task RunAsync()
    {
        while (true)
        {
            Console.WriteLine();
            Console.WriteLine(Menu);
            Console.Write("Выбор: ");
            string? choice = Console.ReadLine()?.Trim();
            if (choice is null or "0")
            {
                return;
            }

            if ((choice is "3" or "4" or "5" or "6") && !api.IsSignedIn)
            {
                Console.WriteLine("Сначала войдите.");
                continue;
            }

            try
            {
                await RunActionAsync(choice);
            }
            catch (EndOfStreamException)
            {
                return;
            }
            catch (HttpRequestException error)
            {
                Console.WriteLine($"Ошибка: {DescribeHttpError(error, choice)}");
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("Ошибка: сервер не ответил вовремя.");
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException
                or FormatException or CryptographicException or InvalidDataException or JsonException or NotSupportedException)
            {
                Console.WriteLine($"Ошибка: {DescribeLocalError(error)}");
            }
        }
    }

    private async Task RunActionAsync(string choice)
    {
        switch (choice)
        {
            case "1":
                await api.RegisterAsync(ReadCredentials());
                Console.WriteLine("Регистрация завершена.");
                break;
            case "2":
                await api.LoginAsync(ReadCredentials());
                Console.WriteLine("Вход выполнен.");
                break;
            case "3":
                await ListAsync();
                break;
            case "4":
                await UploadAsync();
                break;
            case "5":
                await DownloadAsync();
                break;
            case "6":
                await api.DeleteAsync(ReadStoredName());
                Console.WriteLine("Удаление завершено.");
                break;
            case "7":
                byte[] key = RandomNumberGenerator.GetBytes(FileCipher.KeySize);
                try
                {
                    Console.WriteLine($"Ключ файла: {Convert.ToHexString(key)}");
                    Console.WriteLine("Сохраните ключ. Он понадобится для расшифрования.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key);
                }
                break;
            default:
                Console.WriteLine("Выберите пункт меню.");
                break;
        }
    }

    private async Task ListAsync()
    {
        ServerFile[] files = await api.ListAsync();
        if (files.Length == 0)
        {
            Console.WriteLine("Файлов пока нет.");
            return;
        }

        foreach (ServerFile file in files)
        {
            Console.WriteLine($"{file.Path}  ({file.SizeBytes} байт)");
        }
    }

    private async Task UploadAsync()
    {
        string inputPath = ReadLocalPath("Путь к исходному файлу: ");
        string name = ReadLine($"Имя на сервере [{Path.GetFileName(inputPath)}]: ").Trim();
        if (name.Length == 0)
        {
            name = Path.GetFileName(inputPath);
        }

        FileCipherAlgorithm algorithm = ReadRequired("Шифр (1 — RC5, 2 — Twofish): ") switch
        {
            "1" => FileCipherAlgorithm.Rc5,
            "2" => FileCipherAlgorithm.Twofish,
            _ => throw new ArgumentException("Выберите 1 или 2.")
        };

        Console.WriteLine("1 — ECB (демонстрация), 2 — CBC, 3 — PCBC, 4 — CFB");
        Console.WriteLine("5 — OFB, 6 — CTR, 7 — RandomDelta");
        FileCipherMode mode = ReadLine("Режим [2 — CBC]: ").Trim() switch
        {
            "1" => FileCipherMode.Ecb,
            "" or "2" => FileCipherMode.Cbc,
            "3" => FileCipherMode.Pcbc,
            "4" => FileCipherMode.Cfb,
            "5" => FileCipherMode.Ofb,
            "6" => FileCipherMode.Ctr,
            "7" => FileCipherMode.RandomDelta,
            _ => throw new ArgumentException("Выберите режим от 1 до 7.")
        };

        await WithTransferAsync(async (temporary, key, cancellationToken) =>
        {
            await FileCipher.EncryptAsync(inputPath, temporary, algorithm, mode, key, cancellationToken);
            await api.UploadAsync(name, temporary, cancellationToken);
            Console.WriteLine("Файл загружен.");
        });
    }

    private async Task DownloadAsync()
    {
        string name = ReadStoredName();
        string outputPath = ReadLocalPath("Путь для сохранения: ");

        if (File.Exists(outputPath) || Directory.Exists(outputPath))
        {
            throw new ArgumentException("По этому пути уже существует файл или папка.");
        }

        await WithTransferAsync(async (temporary, key, cancellationToken) =>
        {
            await api.DownloadAsync(name, temporary, cancellationToken);
            await FileCipher.DecryptAsync(temporary, outputPath, key, cancellationToken);
            Console.WriteLine("Файл скачан и расшифрован.");
        });
    }

    private static async Task WithTransferAsync(Func<string, byte[], CancellationToken, Task> transfer)
    {
        string hex = ReadSecret("Ключ файла (64 шестнадцатеричных символа): ").Trim();
        if (hex.Length != 2 * FileCipher.KeySize || !hex.All(Uri.IsHexDigit))
        {
            throw new ArgumentException("Ключ должен содержать 64 шестнадцатеричных символа.");
        }

        byte[] key = Convert.FromHexString(hex);
        using var cancellation = new CancellationTokenSource();
        void CancelTransfer(object? sender, ConsoleCancelEventArgs args)
        {
            args.Cancel = true;
            cancellation.Cancel();
        }

        DirectoryInfo? directory = null;
        Console.CancelKeyPress += CancelTransfer;
        try
        {
            directory = Directory.CreateTempSubdirectory("CryptoCoursework-");
            await transfer(Path.Combine(directory.FullName, "transfer.ccw"), key, cancellation.Token);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            Console.WriteLine("Передача отменена.");
        }
        finally
        {
            Console.CancelKeyPress -= CancelTransfer;
            CryptographicOperations.ZeroMemory(key);
            directory?.Delete(recursive: true);
        }
    }

    private static string ReadStoredName()
    {
        string value = ReadRequired("Имя или путь из списка файлов: ");
        return value.StartsWith('/') ? value[1..] : value;
    }

    private static string ReadLocalPath(string prompt)
    {
        string value = ReadRequired(prompt);
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
        {
            value = value[1..^1];
        }

        return value.Length > 0 ? value : throw new ArgumentException("Укажите путь к файлу.");
    }

    private static string DescribeLocalError(Exception error) => error switch
    {
        FileNotFoundException => "Исходный файл не найден.",
        DirectoryNotFoundException => "Папка по указанному пути не найдена.",
        UnauthorizedAccessException => "Нет доступа к файлу или папке.",
        CryptographicException => "Проверьте ключ. Возможно, зашифрованный файл повреждён.",
        InvalidDataException or JsonException => "Получены данные в неверном формате.",
        NotSupportedException => "Этот формат пути или данных не поддерживается.",
        _ => error.Message
    };

    private static Credentials ReadCredentials() => new(ReadRequired("Логин: "), ReadSecret("Пароль: "));

    private static string ReadRequired(string prompt)
    {
        string value = ReadLine(prompt).Trim();
        return value.Length > 0 ? value : throw new ArgumentException("Значение не может быть пустым.");
    }

    private static string ReadLine(string prompt)
    {
        Console.Write(prompt);
        return Console.ReadLine() ?? throw new EndOfStreamException();
    }

    private static string ReadSecret(string prompt)
    {
        if (Console.IsInputRedirected)
        {
            return ReadLine(prompt);
        }

        Console.Write(prompt);
        var value = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);
            switch (key.Key)
            {
                case ConsoleKey.Enter:
                    Console.WriteLine();
                    return value.ToString();
                case ConsoleKey.Backspace:
                    if (value.Length > 0)
                    {
                        value.Length--;
                    }
                    break;
                default:
                    if (!char.IsControl(key.KeyChar))
                    {
                        value.Append(key.KeyChar);
                    }
                    break;
            }
        }
    }

    private static string DescribeHttpError(HttpRequestException error, string choice) => error.StatusCode switch
    {
        null => "Не удалось связаться с сервером.",
        HttpStatusCode.Unauthorized when choice == "2" => "Неверный логин или пароль.",
        HttpStatusCode.Unauthorized => "Сессия истекла. Войдите снова.",
        HttpStatusCode.Conflict when choice == "1" => "Этот логин уже занят.",
        HttpStatusCode.Conflict => "Файл с таким именем уже существует.",
        HttpStatusCode.NotFound => "Файл не найден.",
        HttpStatusCode.BadRequest when choice == "1" =>
            "Логин должен содержать 3–32 латинские буквы, цифры, точки, дефисы или подчёркивания. Пароль — 12–128 символов.",
        HttpStatusCode.BadRequest => "Сервер отклонил имя файла или данные запроса.",
        HttpStatusCode.RequestEntityTooLarge => "Файл слишком большой для загрузки на сервер.",
        _ => $"Сервер вернул HTTP {(int)error.StatusCode.Value}."
    };
}
