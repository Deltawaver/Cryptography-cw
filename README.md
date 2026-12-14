# Курсовой проект по криптографии

Вариант № 33. Файловое хранилище с шифрами RC5 и Twofish.

## Структура

- `CryptoCoursework.Cryptography` — библиотека для реализации шифров.
- `CryptoCoursework.Server` — сервер на ASP.NET Core.
- `CryptoCoursework.Client` — консольный клиент.
- `CryptoCoursework.Tests` — проект для тестов на xUnit.

## Сборка и запуск каркаса

Понадобится .NET 10 SDK. Выполняйте команды из корня репозитория.

```powershell
dotnet build
dotnet run --project src/CryptoCoursework.Server -- --urls http://127.0.0.1:5080
```

Пока сервер запущен, откройте второй терминал и проверьте его ответ.

```powershell
Invoke-RestMethod http://127.0.0.1:5080/health
dotnet run --project src/CryptoCoursework.Client
```

Сервер вернёт `status = ok`, а клиент выведет название проекта и номер варианта. Реализация начинается с RC5 и проверки по контрольным примерам.
