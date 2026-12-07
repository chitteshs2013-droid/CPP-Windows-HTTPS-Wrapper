# CPP-Windows-HTTPS-Wrapper

A lightweight, dependency-free C++ HTTP/1.x and HTTPS client & server library for Windows (`x64`). Built directly on top of native Windows Winsock2 for networking and Windows SChannel / CryptoAPI for TLS encryption—requiring no external dependencies such as OpenSSL or libcurl.

---

## Repository Structure

```text
CPP-Windows-HTTPS-Wrapper/
├── include/
│   └── HTTPS_Parser.h      # Public C++ declarations & inline HTTP parsing helpers
├── lib/
│   └── HTTPS_Parser.lib    # Precompiled Windows-x64 static library
└── README.md
```

---

## Features

* **Zero External Dependencies:** Uses built-in Win32 system libraries (`Ws2_32.lib`, `Secur32.lib`, `Crypt32.lib`).
* **HTTP & HTTPS Client (`HttpClient`):**
  * Supports `GET` and `POST` requests over `http://` and `https://`.
  * Supports IPv4, IPv6 (bracketed notation, e.g., `http://[::1]:8080/`), and custom ports.
  * Handles `Content-Length`, `Transfer-Encoding: chunked` decoding, `1xx` informational responses, and case-insensitive header lookups.
  * Configurable TLS certificate validation (`ignoreCertificateErrors`) and built-in 30-second socket send/receive timeouts.
* **TLS Stream Wrapper (`TlsStream`):**
  * Wraps a Winsock `SOCKET` for client or server TLS encryption via Windows SChannel, including mid-stream TLS renegotiation.
  * Falls back seamlessly to unencrypted plain-text socket I/O when initialized without a server certificate (server mode) or hostname (client mode).
* **Server-Side HTTP/HTTPS Utilities (`HttpServerParser`):**
  * Parses incoming HTTP/1.x requests (`receiveRequest`) and formats HTTP/1.1 responses (`sendResponse`).
  * Loads server certificates directly from the Windows `"MY"` (Personal) Certificate Store via `loadCertificateFromStore`.

---

## Requirements

* **Operating System:** Windows (`x64`, Windows Vista / Server 2008 or newer)
* **Compiler:** MSVC (Visual Studio 2017 or newer recommended)
* **C++ Standard:** C++11 or later
* **System Libraries:** `Ws2_32.lib`, `Secur32.lib`, `Crypt32.lib` *(automatically linked via `#pragma comment(lib, ...)` in `HTTPS_Parser.h`)*

---

## CMake Integration (`Windows-x64`)

Add the repository (or its `include/` and `lib/` directories) to your project and configure `CMakeLists.txt` as follows:

```cmake
cmake_minimum_required(VERSION 3.15)
project(MyWindowsHttpsApp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Ensure Windows-x64 target
if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "HTTPS_Parser.lib requires a Windows-x64 target.")
endif()

# Import the precompiled static library
set(HTTPS_WRAPPER_DIR "${CMAKE_CURRENT_SOURCE_DIR}/CPP-Windows-HTTPS-Wrapper")

add_library(HTTPS_Parser STATIC IMPORTED)
set_target_properties(HTTPS_Parser PROPERTIES
    IMPORTED_LOCATION "${HTTPS_WRAPPER_DIR}/lib/HTTPS_Parser.lib"
    INTERFACE_INCLUDE_DIRECTORIES "${HTTPS_WRAPPER_DIR}/include"
)

# Link required Win32 networking and SChannel libraries
target_link_libraries(HTTPS_Parser INTERFACE
    Ws2_32
    Secur32
    Crypt32
)

# Link HTTPS_Parser to your executable
add_executable(MyApp main.cpp)
target_link_libraries(MyApp PRIVATE HTTPS_Parser)
```

---

## Usage Examples

### 1. HTTP / HTTPS Client (`GET` and `POST`)

```cpp
#include <HTTPS_Parser.h>
#include <iostream>

int main() {
    try {
        // Pass true to ignore TLS certificate validation errors (useful for self-signed certs)
        HttpClient client(false);

        // Perform a GET request
        HttpClient::Response getRes = client.get("https://example.com/");
        std::cout << "Status: " << getRes.statusCode << " " << getRes.reasonPhrase << "\n";
        std::cout << "Content-Type: " << getRes.getHeader("Content-Type") << "\n";
        std::cout << "Body:\n" << getRes.body << "\n\n";

        // Perform a POST request
        std::string jsonPayload = R"({"hello": "world"})";
        HttpClient::Response postRes = client.post(
            "https://example.com/api/data",
            jsonPayload,
            "application/json"
        );
        std::cout << "POST Status: " << postRes.statusCode << "\n";

    } catch (const std::exception& ex) {
        std::cerr << "HTTP Error: " << ex.what() << "\n";
    }
    return 0;
}
```

### 2. HTTPS Server Stream & Request Parsing

```cpp
#include <HTTPS_Parser.h>
#include <iostream>

void handleClient(SOCKET clientSocket) {
    // Load certificate by Subject Name from the Windows "MY" (Personal) store
    PCCERT_CONTEXT serverCert = HttpServerParser::loadCertificateFromStore(L"localhost");
    if (!serverCert) {
        std::cerr << "Certificate not found in Windows MY store.\n";
        closesocket(clientSocket);
        return;
    }

    try {
        // Wrap the accepted Winsock SOCKET in a server-side SChannel TLS stream
        TlsStream tlsStream(clientSocket, /*isServer=*/true, "", serverCert);

        // Receive and parse the incoming HTTP/1.x request
        HttpRequest req = HttpServerParser::receiveRequest(tlsStream);
        std::cout << req.method << " " << req.target << " " << req.httpVersion << "\n";

        // Send an HTTP 200 OK response
        HttpServerParser::sendResponse(
            tlsStream,
            200,
            "OK",
            "text/plain",
            "Hello over Windows SChannel HTTPS!"
        );
    } catch (const std::exception& ex) {
        std::cerr << "Server Error: " << ex.what() << "\n";
    }

    CertFreeCertificateContext(serverCert);
    closesocket(clientSocket);
}
```

---

## API Reference

### `HttpClient`
* `explicit HttpClient(bool ignoreCertificateErrors = false)` — Constructs an HTTP/HTTPS client.
* `void setIgnoreCertificateErrors(bool ignore)` — Toggles TLS certificate validation checks.
* `Response get(const std::string& url) const` — Performs an HTTP/HTTPS `GET` request.
* `Response post(const std::string& url, const std::string& body, const std::string& contentType = "application/octet-stream") const` — Performs an HTTP/HTTPS `POST` request.
* `HttpClient::Response` — Holds `statusCode` (`int`), `reasonPhrase`, `headers`, `body`, and `getHeader(name)` (case-insensitive).

### `TlsStream`
* `TlsStream(SOCKET socket, bool isServer, const std::string& serverName = "", PCCERT_CONTEXT serverCert = nullptr, bool ignoreCertErrors = false)` — Performs the SChannel TLS handshake on an active Winsock `SOCKET` (or operates in raw unencrypted mode if `serverCert == nullptr` on server or `serverName.empty()` on client).
* `void sendAll(const std::string& data)` — Encrypts (if TLS is active) and transmits all bytes over the socket.
* `int recvSome(char* outBuffer, std::size_t outCapacity)` — Reads and decrypts incoming data; returns `0` on clean EOF or TLS `close_notify`.

### `HttpServerParser`
* `static HttpRequest receiveRequest(TlsStream& stream)` — Reads and parses an HTTP/1.x request from a `TlsStream`.
* `static void sendResponse(TlsStream& stream, int statusCode, const std::string& reasonPhrase, const std::string& contentType, const std::string& body)` — Formats and sends an HTTP/1.1 response with `Connection: close`.
* `static PCCERT_CONTEXT loadCertificateFromStore(const std::wstring& subjectName)` — Searches the Windows `"MY"` certificate store by subject string. Free the returned pointer with `CertFreeCertificateContext()`.

---

## Built-In Limits & Defaults

| Parameter | Value |
| :--- | :--- |
| **Max Client Response Size** | `64 MiB` (`67,108,864` bytes) |
| **Max Server Request Body Size** | `64 MiB` (`67,108,864` bytes) |
| **Max Server Request Header Size** | `64 KiB` (`65,536` bytes) |
| **Socket Send / Receive Timeout** | `30 seconds` (`30,000 ms`) |
