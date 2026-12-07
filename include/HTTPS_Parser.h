// HTTPS_Parser.h
// Header-only HTTP/1.x and HTTPS (TLS via Windows SChannel) client & server for Windows.
// Requires linking: Ws2_32.lib, Secur32.lib, Crypt32.lib (handled via #pragma comment).

#ifndef HTTPS_WRAPPER_HPP
#define HTTPS_WRAPPER_HPP

#define SECURITY_WIN32
#define NOMINMAX

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstddef>
#include <cstring>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <security.h>
#include <schnlsp.h>
#include <wincrypt.h>

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Secur32.lib")
#pragma comment(lib, "Crypt32.lib")

// ============================================================================
// TLS Stream Wrapper (Windows SChannel)
// ============================================================================
class TlsStream {
public:
    TlsStream(SOCKET socket, bool isServer, const std::string& serverName = "", PCCERT_CONTEXT serverCert = nullptr, bool ignoreCertErrors = false);
    ~TlsStream();

    TlsStream(const TlsStream&) = delete;
    TlsStream& operator=(const TlsStream&) = delete;

    // Send plain-text bytes (encrypts automatically if TLS is active)
    void sendAll(const std::string& data);

    // Receive decrypted bytes into outBuffer. Returns 0 on clean EOF/close.
    int recvSome(char* outBuffer, std::size_t outCapacity);

private:
    SOCKET socket_;
    bool isServer_;
    bool encrypted_;
    bool ignoreCertErrors_;
    CredHandle credHandle_{};
    CtxtHandle ctxtHandle_{};
    SecPkgContext_StreamSizes streamSizes_{};
    std::string encryptedBuffer_;
    std::string decryptedLeftover_;

    static void rawSendAll(SOCKET sock, const char* data, std::size_t len);

    void initClientTls(const std::string& hostName);

    void performClientHandshake(const std::string& hostName);

    void initServerTls(PCCERT_CONTEXT serverCert);

    void performServerHandshake();
};

// ============================================================================
// HTTP / HTTPS Client
// ============================================================================
class HttpClient {
public:
    struct Response {
        int statusCode = 0;
        std::string reasonPhrase;
        std::vector<std::pair<std::string, std::string>> headers;
        std::string body;

        std::string getHeader(const std::string& name) const {
            const std::string wantedName = toLower(name);
            for (const auto& header : headers) {
                if (toLower(header.first) == wantedName) {
                    return header.second;
                }
            }
            return "";
        }

    private:
        static std::string toLower(std::string value) {
            std::transform(value.begin(), value.end(), value.begin(),
                [](unsigned char character) {
                    return static_cast<char>(std::tolower(character));
                });
            return value;
        }
    };

    explicit HttpClient(bool ignoreCertificateErrors = false)
        : ignoreCertificateErrors_(ignoreCertificateErrors) {
    }

    void setIgnoreCertificateErrors(bool ignore) {
        ignoreCertificateErrors_ = ignore;
    }

    Response get(const std::string& url) const {
        return performRequest("GET", url, "", "");
    }

    Response post(const std::string& url, const std::string& body, const std::string& contentType = "application/octet-stream") const {
        if (containsLineBreak(contentType)) {
            throw std::invalid_argument("Content-Type must not contain line breaks");
        }
        return performRequest("POST", url, body, contentType);
    }

private:
    bool ignoreCertificateErrors_ = false;

    struct ParsedUrl {
        bool isHttps = false;
        std::string host;
        std::string port;
        std::string hostHeader;
        std::string requestTarget;
    };

    class WinsockSession {
    public:
        WinsockSession() {
            WSADATA data{};
            const int result = WSAStartup(MAKEWORD(2, 2), &data);
            if (result != 0) {
                throw std::runtime_error("WSAStartup failed with error " + std::to_string(result));
            }
        }
        ~WinsockSession() { WSACleanup(); }
        WinsockSession(const WinsockSession&) = delete;
        WinsockSession& operator=(const WinsockSession&) = delete;
    };

    class SocketHandle {
    public:
        explicit SocketHandle(SOCKET socket = INVALID_SOCKET) : socket_(socket) {}
        ~SocketHandle() { if (socket_ != INVALID_SOCKET) closesocket(socket_); }
        SocketHandle(const SocketHandle&) = delete;
        SocketHandle& operator=(const SocketHandle&) = delete;
        SOCKET get() const { return socket_; }
    private:
        SOCKET socket_;
    };

    static std::size_t maximumResponseSize() { return 64u * 1024u * 1024u; }

    static ParsedUrl parseUrl(const std::string& url);

    static SocketHandle connectToHost(const ParsedUrl& url);

    static std::string receiveUntilClose(TlsStream& stream);

    static Response parseResponse(const std::string& rawResponse) {
        std::size_t responseOffset = 0;

        while (true) {
            const std::size_t headerEnd = rawResponse.find("\r\n\r\n", responseOffset);
            if (headerEnd == std::string::npos) {
                throw std::runtime_error("Malformed HTTP response: headers are incomplete");
            }

            const std::string headerBlock = rawResponse.substr(responseOffset, headerEnd - responseOffset);
            std::istringstream headerStream(headerBlock);
            std::string statusLine;
            if (!std::getline(headerStream, statusLine)) {
                throw std::runtime_error("Malformed HTTP response: missing status line");
            }
            removeTrailingCarriageReturn(statusLine);

            std::istringstream statusStream(statusLine);
            std::string httpVersion;
            Response response;
            if (!(statusStream >> httpVersion >> response.statusCode) ||
                httpVersion.compare(0, 5, "HTTP/") != 0 ||
                response.statusCode < 100 || response.statusCode > 999) {
                throw std::runtime_error("Malformed HTTP response status line");
            }
            std::getline(statusStream, response.reasonPhrase);
            response.reasonPhrase = trim(response.reasonPhrase);

            std::string headerLine;
            while (std::getline(headerStream, headerLine)) {
                removeTrailingCarriageReturn(headerLine);
                if (headerLine.empty()) continue;

                const std::size_t colon = headerLine.find(':');
                if (colon == std::string::npos || colon == 0) {
                    throw std::runtime_error("Malformed HTTP response header");
                }
                response.headers.emplace_back(trim(headerLine.substr(0, colon)), trim(headerLine.substr(colon + 1)));
            }

            const std::size_t bodyStart = headerEnd + 4;
            if (response.statusCode >= 100 && response.statusCode < 200 && response.statusCode != 101) {
                responseOffset = bodyStart;
                continue;
            }
            if (response.statusCode == 101 || response.statusCode == 204 || response.statusCode == 304) {
                return response;
            }

            const std::string encodedBody = rawResponse.substr(bodyStart);
            const std::string transferEncoding = toLower(response.getHeader("Transfer-Encoding"));

            if (transferEncoding.find("chunked") != std::string::npos) {
                response.body = decodeChunkedBody(encodedBody);
                return response;
            }

            const std::string contentLengthText = response.getHeader("Content-Length");
            if (!contentLengthText.empty()) {
                const std::size_t contentLength = std::stoull(trim(contentLengthText));
                if (encodedBody.size() < contentLength) {
                    throw std::runtime_error("HTTP response body is shorter than Content-Length");
                }
                response.body.assign(encodedBody.data(), contentLength);
                return response;
            }

            response.body = encodedBody;
            return response;
        }
    }

    static std::string decodeChunkedBody(const std::string& encodedBody) {
        std::string decodedBody;
        std::size_t position = 0;

        while (true) {
            const std::size_t lineEnd = encodedBody.find("\r\n", position);
            if (lineEnd == std::string::npos) throw std::runtime_error("Malformed chunked response");

            std::string sizeText = encodedBody.substr(position, lineEnd - position);
            const std::size_t extension = sizeText.find(';');
            if (extension != std::string::npos) sizeText.resize(extension);
            sizeText = trim(sizeText);

            unsigned long long chunkSize = std::stoull(sizeText, nullptr, 16);
            position = lineEnd + 2;

            if (chunkSize == 0) return decodedBody;

            const std::size_t chunkLength = static_cast<std::size_t>(chunkSize);
            decodedBody.append(encodedBody.data() + position, chunkLength);
            position += chunkLength + 2;
        }
    }

    Response performRequest(const std::string& method, const std::string& urlText, const std::string& body, const std::string& contentType) const;

    static std::string toLower(std::string value) {
        std::transform(value.begin(), value.end(), value.begin(),
            [](unsigned char character) { return static_cast<char>(std::tolower(character)); });
        return value;
    }

    static std::string trim(const std::string& value) {
        std::size_t first = 0;
        while (first < value.size() && std::isspace(static_cast<unsigned char>(value[first]))) ++first;
        std::size_t last = value.size();
        while (last > first && std::isspace(static_cast<unsigned char>(value[last - 1]))) --last;
        return value.substr(first, last - first);
    }

    static void removeTrailingCarriageReturn(std::string& value) {
        if (!value.empty() && value.back() == '\r') value.pop_back();
    }

    static bool containsLineBreak(const std::string& value) {
        return value.find('\r') != std::string::npos || value.find('\n') != std::string::npos;
    }
};

// ============================================================================
// Server-Side HTTP & HTTPS Parsing / Response Helper
// ============================================================================
struct HttpRequest {
    std::string method;
    std::string target;
    std::string httpVersion;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;

    std::string getHeader(const std::string& name) const {
        std::string wanted = name;
        std::transform(wanted.begin(), wanted.end(), wanted.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

        for (const auto& h : headers) {
            std::string current = h.first;
            std::transform(current.begin(), current.end(), current.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (current == wanted) return h.second;
        }
        return "";
    }
};

class HttpServerParser {
public:
    // Receives and parses an HTTP or HTTPS request over a TlsStream
    static HttpRequest receiveRequest(TlsStream& stream);

    static void sendResponse(TlsStream& stream, int statusCode, const std::string& reasonPhrase, const std::string& contentType, const std::string& body) {
        std::ostringstream res;
        res << "HTTP/1.1 " << statusCode << " " << reasonPhrase << "\r\n"
            << "Content-Type: " << contentType << "\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n\r\n"
            << body;

        stream.sendAll(res.str());
    }

    // Helper: Load a certificate by Subject Name from the Windows "MY" certificate store
    static PCCERT_CONTEXT loadCertificateFromStore(const std::wstring& subjectName) {
        HCERTSTORE hStore = CertOpenSystemStoreW(0, L"MY");
        if (!hStore) return nullptr;

        PCCERT_CONTEXT pCert = CertFindCertificateInStore(
            hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0, CERT_FIND_SUBJECT_STR_W, subjectName.c_str(), nullptr);

        CertCloseStore(hStore, 0);
        return pCert;
    }

private:
    static std::string trim(const std::string& s) {
        std::size_t first = 0;
        while (first < s.size() && std::isspace(static_cast<unsigned char>(s[first]))) ++first;
        std::size_t last = s.size();
        while (last > first && std::isspace(static_cast<unsigned char>(s[last - 1]))) --last;
        return s.substr(first, last - first);
    }
};

#endif // HTTPS_WRAPPER_HPP
