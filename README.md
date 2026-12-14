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

Сервер вернёт `status = ok`, а клиент выведет название проекта и номер варианта.

## Проверка RC5

RC5 работает с 32-битными словами и блоками по 8 байт. По умолчанию используется 12 раундов. Тесты сверяют шифрование и расшифрование с контрольными примерами из [RFC 2040, раздел 9.3](https://datatracker.ietf.org/doc/html/rfc2040#section-9.3).

```powershell
dotnet test
```
