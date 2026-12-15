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

## Шифрование файлов

Библиотека предоставляет методы `FileCipher.EncryptAsync` и `FileCipher.DecryptAsync`. Оба принимают пути к исходному и выходному файлам и случайный ключ из 32 байт. При шифровании выбирается RC5 или Twofish, при расшифровании алгоритм определяется из заголовка. Выходной файл создаётся после успешной обработки. Если файл по этому пути уже существует, операция завершается ошибкой.

Формат файла содержит сигнатуру версии `CCW1`, идентификатор алгоритма, соль из 16 байт, IV размером с блок шифра, данные в режиме CBC с дополнением PKCS#7 и тег HMAC-SHA-256. HKDF-SHA-256 выводит из исходного ключа отдельные ключи шифрования и проверки целостности. Тег охватывает заголовок и шифротекст.

## Регистрация и вход

Пока консольный клиент в разработке, запросы можно проверить через PowerShell при запущенном сервере.

```powershell
$base = 'http://127.0.0.1:5080'
$body = @{ login = 'student33'; password = 'ExamplePass-33' } | ConvertTo-Json
Invoke-RestMethod "$base/auth/register" -Method Post -ContentType 'application/json' -Body $body
$session = Invoke-RestMethod "$base/auth/login" -Method Post -ContentType 'application/json' -Body $body
Invoke-RestMethod "$base/auth/me" -Headers @{ Authorization = "Bearer $($session.token)" }
```

Регистрация возвращает 201, повторный логин — 409. Регистр букв логина при входе не учитывается. При неверном логине, пароле или токене сервер возвращает 401.

Сервер сохраняет учётные записи с хешами паролей в `App_Data/users` относительно каталога сервера. Корневую папку данных можно задать через `Storage:Root`. Случайные токены живут восемь часов и хранятся в памяти сервера. После его перезапуска нужно войти снова.
