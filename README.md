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

## Проверка шифров

RC5 работает с 32-битными словами и блоками по 8 байт. По умолчанию используется 12 раундов. Тесты сверяют шифрование и расшифрование с контрольными примерами из [RFC 2040, раздел 9.3](https://datatracker.ietf.org/doc/html/rfc2040#section-9.3).

Twofish использует 16 раундов, блоки по 16 байт и ключи длиной 128, 192 или 256 бит. Более короткие ключи дополняются нулями до ближайшей поддерживаемой длины. Тесты используют контрольные примеры из [приложения A к описанию Twofish](https://www.schneier.com/wp-content/uploads/2016/02/paper-twofish-paper.pdf#page=65).

```powershell
dotnet test
```
