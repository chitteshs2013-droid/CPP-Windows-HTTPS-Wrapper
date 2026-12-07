# CPP-Windows-HTTPS-Wrapper

A lightweight, zero-dependency C++ HTTP/1.x and HTTPS client & server library for **Windows-x64**. Built directly on top of native Windows Winsock2 (`Ws2_32`) and Windows SChannel / CryptoAPI (`Secur32`, `Crypt32`), it eliminates the need for external third-party TLS libraries such as OpenSSL or libcurl.

---

## Repository Structure

```text
CPP-Windows-HTTPS-Wrapper/
├── CMakeLists.txt
├── include/
│   └── HTTPS_Parser.h
└── lib/
    ├── Debug/
    │   └── HTTPS_Parser.lib
    └── Release/
        └── HTTPS_Parser.lib
```

---

## Features

* **Zero External Dependencies:** Uses native Win32 APIs (`Ws2_32.lib`, `Secur32.lib`, `Crypt32.lib`).
* **HTTP & HTTPS Client (`HttpClient`):**
  * Supports `GET` and `POST` requests with custom `Content-Type` headers.
  * Parses IPv4, hostname, and bracketed IPv6 URLs (e.g., `https://[::1]:8443/path`).
  * Automatic `Content-Length` handling and `Transfer-Encoding: chunked` body decoding.
  * Case-insensitive response header lookup (`getHeader`).
  * Built-in 30-second send/receive socket timeouts and a 64 MiB maximum response cap.
  * Optional certificate validation bypass for local development/testing.
* **Server-Side HTTP/HTTPS Stream & Parser (`TlsStream` & `HttpServerParser`):**
  * Wraps Winsock `SOCKET` handles in an SChannel TLS stream (with plain-text fallback when no server certificate or SNI hostname is supplied).
  * Handles TLS session renegotiation (`SEC_I_RENEGOTIATE`) and clean `close_notify` shutdowns (`SEC_I_CONTEXT_EXPIRED`).
  * Parses incoming HTTP/1.x requests (up to 64 KiB header size and 64 MiB payload limit) and formats HTTP/1.1 responses.
  * Loads X.509 server certificates directly from the Windows `"MY"` (Personal) Certificate Store.

---

## Requirements

* **Platform:** Windows-x64 (64-bit Windows Vista / Server 2008 or newer)
* **Compiler:** MSVC (Visual Studio 2019 / 2022) targeting `x64`
* **C++ Standard:** C++11 or later
* **System Libraries:** `Ws2_32.lib`, `Secur32.lib`, `Crypt32.lib`

---

## Integration (CMake — Windows-x64)

### Option A: Using the included `CMakeLists.txt` (Recommended)

Add this repository as a subdirectory in your project's `CMakeLists.txt`. CMake will automatically select `lib/Debug/HTTPS_Parser.lib` for Debug builds and `lib/Release/HTTPS_Parser.lib` for Release builds:

```cmake
cmake_minimum_required(VERSION 3.15)
project(MyApp CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Add CPP-Windows-HTTPS-Wrapper
add_subdirectory(path/to/CPP-Windows-HTTPS-Wrapper)

add_executable(MyApp main.cpp)
target_link_libraries(MyApp PRIVATE HTTPS_Parser)
```

### Option B: Manual Target Setup

If you prefer defining the imported target directly inside your own `CMakeLists.txt`:

```cmake
if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "HTTPS_Parser only supports Windows-x64.")
endif()

set(HTTPS_WRAPPER_DIR "${CMAKE_CURRENT_SOURCE_DIR}/path/to/CPP-Windows-HTTPS-Wrapper")

add_library(HTTPS_Parser STATIC IMPORTED)
set_target_properties(HTTPS_Parser PROPERTIES
    IMPORTED_CONFIGURATIONS "DEBUG;RELEASE"
    IMPORTED_LOCATION_DEBUG "${HTTPS_WRAPPER_DIR}/lib/Debug/HTTPS_Parser.lib"
    IMPORTED_LOCATION_RELEASE "${HTTPS_WRAPPER_DIR}/lib/Release/HTTPS_Parser.lib"
    MAP_IMPORTED_CONFIG_MINSIZEREL Release
    MAP_IMPORTED_CONFIG_RELWITHDEBINFO Release
    INTERFACE_INCLUDE_DIRECTORIES "${HTTPS_WRAPPER_DIR}/include"
)

target_link_libraries(HTTPS_Parser INTERFACE Ws2_32 Secur32 Crypt32)

# Link against your executable
target_link_libraries(MyApp PRIVATE HTTPS_Parser)
```

*(Note: Ensure your project's MSVC runtime library setting—`/MDd` for Debug and `/MD` for Release, or `/MTd` and `/MT`—matches the configuration used to compile `HTTPS_Parser.lib`.)*

---

## Usage Examples

### 1. HTTPS Client (`GET` and `POST`)

```cpp
#include <HTTPS_Parser.h>
#include <iostream>

int main() {
    try {
        // Pass true to ignore SSL/TLS certificate validation errors (useful for self-signed certs)
        HttpClient client(false);

        // Perform a GET request
        HttpClient::Response getRes = client.get("https://example.com/");
        std::cout << "Status: " << getRes.statusCode << " " << getRes.reasonPhrase << "\n";
        std::cout << "Content-Type: " << getRes.getHeader("Content-Type") << "\n";
        std::cout << "Body:\n" << getRes.body << "\n\n";

        // Perform a POST request
        std::string jsonBody = R"({"hello":"world"})";
        HttpClient::Response postRes = client.post(
            "https://httpbin.org/post",
            jsonBody,
            "application/json"
        );
        std::cout << "POST Status: " << postRes.statusCode << "\n";
        std::cout << "Response:\n" << postRes.body << "\n";

    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
    }
    return 0;
}
```

### 2. HTTPS Server Connection Handler

```cpp
#include <HTTPS_Parser.h>
#include <iostream>

void handleClient(SOCKET clientSocket) {
    // Load server certificate by Subject Name from the Windows "MY" (Personal) store
    PCCERT_CONTEXT serverCert = HttpServerParser::loadCertificateFromStore(L"localhost");
    if (!serverCert) {
        std::cerr << "Certificate 'localhost' not found in Windows MY store.\n";
        closesocket(clientSocket);
        return;
    }

    try {
        // Perform SChannel server TLS handshake on the accepted Winsock socket
        TlsStream stream(clientSocket, /*isServer=*/true, "", serverCert);

        // Receive and parse the incoming HTTP/1.x request
        HttpRequest req = HttpServerParser::receiveRequest(stream);
        std::cout << req.method << " " << req.target << " " << req.httpVersion << "\n";
        std::cout << "Host: " << req.getHeader("Host") << "\n";

        // Send an HTTP/1.1 200 OK response
        HttpServerParser::sendResponse(
            stream,
            200,
            "OK",
            "application/json",
            R"({"status":"ok"})"
        );
    } catch (const std::exception& ex) {
        std::cerr << "Server error: " << ex.what() << "\n";
    }

    CertFreeCertificateContext(serverCert);
    closesocket(clientSocket);
}
```

---

## Local HTTPS Testing (Self-Signed Certificate)

To test `HttpServerParser` locally over HTTPS, generate a self-signed certificate in the Windows Personal (`Cert:\CurrentUser\My`) store using PowerShell:

```powershell
# 1. Create a self-signed certificate valid for localhost in your Personal ("MY") store
$cert = New-SelfSignedCertificate `
    -DnsName "localhost" `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -FriendlyName "HTTPS_Parser Localhost Test" `
    -NotAfter (Get-Date).AddYears(1)

# 2. (Optional) Trust the certificate locally so HttpClient(false) validates it without errors
$rootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root", "CurrentUser")
$rootStore.Open("ReadWrite")
$rootStore.Add($cert)
$rootStore.Close()
```

Once created, `HttpServerParser::loadCertificateFromStore(L"localhost")` will find and load this certificate automatically. To remove it later, open `certmgr.msc` and delete the certificate from **Personal -> Certificates** and **Trusted Root Certification Authorities -> Certificates**.

---

## API Reference

### `HttpClient`
| Method / Member | Description |
| :--- | :--- |
| `explicit HttpClient(bool ignoreCertificateErrors = false)` | Constructs an HTTP/HTTPS client instance. |
| `void setIgnoreCertificateErrors(bool ignore)` | Enables or disables TLS certificate verification errors. |
| `Response get(const std::string& url) const` | Sends an HTTP/1.1 `GET` request to an `http://` or `https://` URL. |
| `Response post(const std::string& url, const std::string& body, const std::string& contentType = "application/octet-stream") const` | Sends an HTTP/1.1 `POST` request with the given payload and `Content-Type`. |
| `HttpClient::Response` | Struct holding `statusCode` (`int`), `reasonPhrase`, `headers`, `body`, and `getHeader(name)`. |

### `TlsStream`
| Method / Member | Description |
| :--- | :--- |
| `TlsStream(SOCKET socket, bool isServer, const std::string& serverName = "", PCCERT_CONTEXT serverCert = nullptr, bool ignoreCertErrors = false)` | Initializes an SChannel TLS session (or plain-text socket wrapper if `serverName` / `serverCert` is omitted). |
| `void sendAll(const std::string& data)` | Encrypts (if TLS is active) and sends all bytes over the socket. |
| `int recvSome(char* outBuffer, std::size_t outCapacity)` | Decrypts and reads available bytes into `outBuffer`; returns `0` on clean connection close. |

### `HttpServerParser` & `HttpRequest`
| Method / Member | Description |
| :--- | :--- |
| `static HttpRequest receiveRequest(TlsStream& stream)` | Reads and parses an HTTP/1.x request line, headers, and `Content-Length` body. |
| `static void sendResponse(TlsStream& stream, int statusCode, const std::string& reasonPhrase, const std::string& contentType, const std::string& body)` | Formats and transmits an HTTP/1.1 response with `Connection: close`. |
| `static PCCERT_CONTEXT loadCertificateFromStore(const std::wstring& subjectName)` | Finds a certificate by subject string in the Windows `"MY"` store. Free with `CertFreeCertificateContext()`. |
| `HttpRequest` | Struct holding `method`, `target`, `httpVersion`, `headers`, `body`, and `getHeader(name)`. |
