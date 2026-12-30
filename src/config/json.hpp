#pragma once

/**
 * @file config/json.hpp
 * @brief 高性能轻量级零依赖 JSON / JSON5 解析器。
 *
 * 核心特性：
 * 1. 递归下降解析，支持标准 JSON 以及宽松 JSON5（包含单行注释、多行注释、尾逗号）；
 * 2. 强类型 std::variant 存储，支持 null, bool, int64, double, string, array, object；
 * 3. 严格无异常错误传递 (std::expected<Value, std::string>)，防御性内存保护。
 */

#include <cctype>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace mynet::json
{

    class Value;
    using Array = std::vector<Value>;
    using Object = std::map<std::string, Value, std::less<>>;

    class Value
    {
    public:
        using Storage = std::variant<std::monostate, bool, int64_t, double, std::string, Array, Object>;

    private:
        Storage data_{std::monostate{}};

    public:
        Value() noexcept = default;
        Value(std::monostate) noexcept : data_(std::monostate{}) {}
        Value(bool b) noexcept : data_(b) {}
        Value(int i) noexcept : data_(static_cast<int64_t>(i)) {}
        Value(int64_t i) noexcept : data_(i) {}
        Value(uint32_t u) noexcept : data_(static_cast<int64_t>(u)) {}
        Value(uint64_t u) noexcept : data_(static_cast<int64_t>(u)) {}
        Value(double d) noexcept : data_(d) {}
        Value(std::string s) noexcept : data_(std::move(s)) {}
        Value(std::string_view sv) : data_(std::string(sv)) {}
        Value(const char *s) : data_(std::string(s)) {}
        Value(Array arr) noexcept : data_(std::move(arr)) {}
        Value(Object obj) noexcept : data_(std::move(obj)) {}

        [[nodiscard]] bool isNull() const noexcept { return std::holds_alternative<std::monostate>(data_); }
        [[nodiscard]] bool isBool() const noexcept { return std::holds_alternative<bool>(data_); }
        [[nodiscard]] bool isInt() const noexcept { return std::holds_alternative<int64_t>(data_); }
        [[nodiscard]] bool isDouble() const noexcept { return std::holds_alternative<double>(data_); }
        [[nodiscard]] bool isNumber() const noexcept { return isInt() || isDouble(); }
        [[nodiscard]] bool isString() const noexcept { return std::holds_alternative<std::string>(data_); }
        [[nodiscard]] bool isArray() const noexcept { return std::holds_alternative<Array>(data_); }
        [[nodiscard]] bool isObject() const noexcept { return std::holds_alternative<Object>(data_); }

        [[nodiscard]] bool asBool(bool defaultVal = false) const noexcept
        {
            if (const auto *p = std::get_if<bool>(&data_))
                return *p;
            return defaultVal;
        }

        [[nodiscard]] int64_t asInt(int64_t defaultVal = 0) const noexcept
        {
            if (const auto *p = std::get_if<int64_t>(&data_))
                return *p;
            if (const auto *d = std::get_if<double>(&data_))
                return static_cast<int64_t>(*d);
            return defaultVal;
        }

        [[nodiscard]] double asDouble(double defaultVal = 0.0) const noexcept
        {
            if (const auto *d = std::get_if<double>(&data_))
                return *d;
            if (const auto *p = std::get_if<int64_t>(&data_))
                return static_cast<double>(*p);
            return defaultVal;
        }

        [[nodiscard]] std::string_view asString(std::string_view defaultVal = "") const noexcept
        {
            if (const auto *s = std::get_if<std::string>(&data_))
                return *s;
            return defaultVal;
        }

        [[nodiscard]] const Array &asArray() const noexcept
        {
            static const Array kEmptyArray{};
            if (const auto *a = std::get_if<Array>(&data_))
                return *a;
            return kEmptyArray;
        }

        [[nodiscard]] const Object &asObject() const noexcept
        {
            static const Object kEmptyObject{};
            if (const auto *o = std::get_if<Object>(&data_))
                return *o;
            return kEmptyObject;
        }

        [[nodiscard]] const Value *get(std::string_view key) const noexcept
        {
            if (const auto *o = std::get_if<Object>(&data_))
            {
                auto it = o->find(key);
                if (it != o->end())
                    return &it->second;
            }
            return nullptr;
        }

        [[nodiscard]] bool contains(std::string_view key) const noexcept { return get(key) != nullptr; }

        const Value &operator[](std::string_view key) const noexcept
        {
            static const Value kNullValue{};
            const Value *v = get(key);
            return v ? *v : kNullValue;
        }

        const Value &operator[](size_t idx) const noexcept
        {
            static const Value kNullValue{};
            if (const auto *a = std::get_if<Array>(&data_))
            {
                if (idx < a->size())
                    return (*a)[idx];
            }
            return kNullValue;
        }
    };

    class Parser
    {
    private:
        std::string_view src_{};
        size_t cursor_{0};

    public:
        explicit Parser(std::string_view json) noexcept : src_(json) {}

        std::expected<Value, std::string> parse()
        {
            skipWhitespace();
            if (eof())
            {
                return std::unexpected("Empty JSON document");
            }

            auto res = parseValue();
            if (!res)
            {
                return res;
            }

            skipWhitespace();
            if (!eof())
            {
                return std::unexpected(errorAt("Unexpected trailing characters after JSON root"));
            }

            return res;
        }

    private:
        [[nodiscard]] inline bool eof() const noexcept { return cursor_ >= src_.size(); }
        [[nodiscard]] inline char peek() const noexcept { return eof() ? '\0' : src_[cursor_]; }
        inline char advance() noexcept { return eof() ? '\0' : src_[cursor_++]; }

        void skipWhitespace()
        {
            while (!eof())
            {
                const char c = peek();
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
                {
                    advance();
                    continue;
                }
                // 支持行注释 //
                if (c == '/' && cursor_ + 1 < src_.size() && src_[cursor_ + 1] == '/')
                {
                    advance();
                    advance();
                    while (!eof() && peek() != '\n')
                    {
                        advance();
                    }
                    continue;
                }
                // 支持块注释 /* */
                if (c == '/' && cursor_ + 1 < src_.size() && src_[cursor_ + 1] == '*')
                {
                    advance();
                    advance();
                    while (!eof())
                    {
                        if (peek() == '*' && cursor_ + 1 < src_.size() && src_[cursor_ + 1] == '/')
                        {
                            advance();
                            advance();
                            break;
                        }
                        advance();
                    }
                    continue;
                }
                break;
            }
        }

        std::string errorAt(std::string_view msg) const
        {
            return std::string(msg) + " at offset " + std::to_string(cursor_);
        }

        std::expected<Value, std::string> parseValue()
        {
            skipWhitespace();
            if (eof())
            {
                return std::unexpected(errorAt("Unexpected EOF while parsing value"));
            }

            const char c = peek();
            if (c == '{')
                return parseObject();
            if (c == '[')
                return parseArray();
            if (c == '"')
                return parseString();
            if (c == 't' || c == 'f')
                return parseBool();
            if (c == 'n')
                return parseNull();
            if (c == '-' || (c >= '0' && c <= '9'))
                return parseNumber();

            return std::unexpected(errorAt(std::string("Unexpected character '") + c + "'"));
        }

        std::expected<Value, std::string> parseObject()
        {
            advance(); // consume '{'
            Object obj;

            while (true)
            {
                skipWhitespace();
                if (eof())
                {
                    return std::unexpected(errorAt("Unterminated object: expected '}' or key"));
                }
                if (peek() == '}')
                {
                    advance();
                    break;
                }

                if (peek() != '"')
                {
                    return std::unexpected(errorAt("Expected string key in object"));
                }

                auto keyRes = parseString();
                if (!keyRes)
                    return keyRes;
                std::string key = std::string(keyRes->asString());

                skipWhitespace();
                if (eof() || peek() != ':')
                {
                    return std::unexpected(errorAt("Expected ':' after key"));
                }
                advance(); // consume ':'

                auto valRes = parseValue();
                if (!valRes)
                    return valRes;
                obj[std::move(key)] = std::move(*valRes);

                skipWhitespace();
                if (eof())
                {
                    return std::unexpected(errorAt("Unterminated object after value"));
                }
                if (peek() == ',')
                {
                    advance(); // consume ','
                    skipWhitespace();
                    if (peek() == '}') // 支持尾逗号
                    {
                        advance();
                        break;
                    }
                }
                else if (peek() == '}')
                {
                    advance();
                    break;
                }
                else
                {
                    return std::unexpected(errorAt("Expected ',' or '}' in object"));
                }
            }
            return Value(std::move(obj));
        }

        std::expected<Value, std::string> parseArray()
        {
            advance(); // consume '['
            Array arr;

            while (true)
            {
                skipWhitespace();
                if (eof())
                {
                    return std::unexpected(errorAt("Unterminated array: expected ']'"));
                }
                if (peek() == ']')
                {
                    advance();
                    break;
                }

                auto valRes = parseValue();
                if (!valRes)
                    return valRes;
                arr.push_back(std::move(*valRes));

                skipWhitespace();
                if (eof())
                {
                    return std::unexpected(errorAt("Unterminated array after element"));
                }
                if (peek() == ',')
                {
                    advance();
                    skipWhitespace();
                    if (peek() == ']') // 支持尾逗号
                    {
                        advance();
                        break;
                    }
                }
                else if (peek() == ']')
                {
                    advance();
                    break;
                }
                else
                {
                    return std::unexpected(errorAt("Expected ',' or ']' in array"));
                }
            }
            return Value(std::move(arr));
        }

        std::expected<Value, std::string> parseString()
        {
            advance(); // consume '"'
            std::string out;
            out.reserve(32);

            while (!eof())
            {
                const char c = advance();
                if (c == '"')
                {
                    return Value(std::move(out));
                }
                if (c == '\\')
                {
                    if (eof())
                    {
                        return std::unexpected(errorAt("Unterminated escape sequence in string"));
                    }
                    const char esc = advance();
                    switch (esc)
                    {
                    case '"':
                        out.push_back('"');
                        break;
                    case '\\':
                        out.push_back('\\');
                        break;
                    case '/':
                        out.push_back('/');
                        break;
                    case 'b':
                        out.push_back('\b');
                        break;
                    case 'f':
                        out.push_back('\f');
                        break;
                    case 'n':
                        out.push_back('\n');
                        break;
                    case 'r':
                        out.push_back('\r');
                        break;
                    case 't':
                        out.push_back('\t');
                        break;
                    case 'u':
                    {
                        // 4 字节十六进制 unicode 字符转义，按 JSON 规范解码为 UTF-8（含代理对处理）
                        const auto hexDigit = [](char h) noexcept -> int
                        {
                            if (h >= '0' && h <= '9')
                                return h - '0';
                            if (h >= 'a' && h <= 'f')
                                return h - 'a' + 10;
                            if (h >= 'A' && h <= 'F')
                                return h - 'A' + 10;
                            return -1;
                        };
                        auto readHex4 = [&]() -> std::expected<uint32_t, std::string>
                        {
                            uint32_t cp = 0;
                            for (int i = 0; i < 4; ++i)
                            {
                                if (eof())
                                    return std::unexpected(errorAt("Truncated \\u unicode escape"));
                                const int v = hexDigit(advance());
                                if (v < 0)
                                    return std::unexpected(errorAt("Invalid hex digit in \\u unicode escape"));
                                cp = (cp << 4) | static_cast<uint32_t>(v);
                            }
                            return cp;
                        };
                        const auto cpRes = readHex4();
                        if (!cpRes.has_value())
                        {
                            return std::unexpected(cpRes.error());
                        }
                        uint32_t scalar = *cpRes;
                        // 高代理项后跟随 \uDC00-\uDFFF 低代理项时合并为码点
                        if (scalar >= 0xD800 && scalar <= 0xDBFF && cursor_ + 6 <= src_.size() &&
                            src_[cursor_] == '\\' && src_[cursor_ + 1] == 'u')
                        {
                            const size_t saved = cursor_;
                            cursor_ += 2;
                            uint32_t lo = 0;
                            bool ok = true;
                            for (int i = 0; i < 4 && ok; ++i)
                            {
                                const int v = hexDigit(src_[cursor_++]);
                                ok = v >= 0;
                                lo = (lo << 4) | static_cast<uint32_t>(v);
                            }
                            if (ok && lo >= 0xDC00 && lo <= 0xDFFF)
                            {
                                scalar = 0x10000 + ((scalar - 0xD800) << 10) + (lo - 0xDC00);
                            }
                            else
                            {
                                cursor_ = saved; // 非法低代理项，回退按孤立高代理项处理
                            }
                        }
                        // RFC 8259: 孤立代理项非法，拒绝以避免产生非法 UTF-8
                        if (scalar >= 0xD800 && scalar <= 0xDFFF)
                        {
                            return std::unexpected(errorAt("Unpaired surrogate escape in string"));
                        }
                        // 标准 UTF-8 编码
                        if (scalar < 0x80)
                        {
                            out.push_back(static_cast<char>(scalar));
                        }
                        else if (scalar < 0x800)
                        {
                            out.push_back(static_cast<char>(0xC0 | (scalar >> 6)));
                            out.push_back(static_cast<char>(0x80 | (scalar & 0x3F)));
                        }
                        else if (scalar < 0x10000)
                        {
                            out.push_back(static_cast<char>(0xE0 | (scalar >> 12)));
                            out.push_back(static_cast<char>(0x80 | ((scalar >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (scalar & 0x3F)));
                        }
                        else
                        {
                            out.push_back(static_cast<char>(0xF0 | (scalar >> 18)));
                            out.push_back(static_cast<char>(0x80 | ((scalar >> 12) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | ((scalar >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (scalar & 0x3F)));
                        }
                        break;
                    }
                    default:
                        return std::unexpected(errorAt("Invalid escape sequence in string"));
                    }
                }
                else
                {
                    if (static_cast<unsigned char>(c) < 0x20)
                        return std::unexpected(errorAt("Unescaped control character in string"));
                    out.push_back(c);
                }
            }
            return std::unexpected(errorAt("Unterminated string literal"));
        }

        std::expected<Value, std::string> parseBool()
        {
            if (src_.substr(cursor_).starts_with("true"))
            {
                cursor_ += 4;
                return Value(true);
            }
            if (src_.substr(cursor_).starts_with("false"))
            {
                cursor_ += 5;
                return Value(false);
            }
            return std::unexpected(errorAt("Invalid boolean literal"));
        }

        std::expected<Value, std::string> parseNull()
        {
            if (src_.substr(cursor_).starts_with("null"))
            {
                cursor_ += 4;
                return Value(std::monostate{});
            }
            return std::unexpected(errorAt("Invalid null literal"));
        }

        std::expected<Value, std::string> parseNumber()
        {
            const size_t start = cursor_;
            if (peek() == '-')
            {
                advance();
                // RFC 8259: '-' 后必须紧跟数字
                if (eof() || !std::isdigit(static_cast<unsigned char>(peek())))
                    return std::unexpected(errorAt("Malformed number: '-' must be followed by a digit"));
            }
            // 前导零检查：不允许 "01"、"012"
            if (peek() == '0')
            {
                advance();
                if (!eof() && std::isdigit(static_cast<unsigned char>(peek())))
                    return std::unexpected(errorAt("Malformed number: leading zero not allowed"));
            }
            while (!eof() && std::isdigit(static_cast<unsigned char>(peek())))
            {
                advance();
            }

            bool isFloat = false;
            if (!eof() && peek() == '.')
            {
                isFloat = true;
                advance();
                // RFC 8259: '.' 后必须紧跟至少一位数字
                if (eof() || !std::isdigit(static_cast<unsigned char>(peek())))
                    return std::unexpected(errorAt("Malformed number: '.' must be followed by a digit"));
                while (!eof() && std::isdigit(static_cast<unsigned char>(peek())))
                {
                    advance();
                }
            }
            if (!eof() && (peek() == 'e' || peek() == 'E'))
            {
                isFloat = true;
                advance();
                // RFC 8259: 指数符号后必须紧跟至少一位数字
                if (!eof() && (peek() == '+' || peek() == '-'))
                {
                    advance();
                }
                if (eof() || !std::isdigit(static_cast<unsigned char>(peek())))
                    return std::unexpected(errorAt("Malformed number: exponent must contain digits"));
                while (!eof() && std::isdigit(static_cast<unsigned char>(peek())))
                {
                    advance();
                }
            }

            std::string_view numStr = src_.substr(start, cursor_ - start);
            if (isFloat)
            {
                std::string s(numStr);
                char *end = nullptr;
                double d = std::strtod(s.c_str(), &end);
                if (end != s.c_str() + s.size())
                {
                    return std::unexpected(errorAt("Malformed floating point number"));
                }
                return Value(d);
            }

            int64_t val = 0;
            auto [ptr, ec] = std::from_chars(numStr.data(), numStr.data() + numStr.size(), val);
            if (ec == std::errc::result_out_of_range)
            {
                // RFC 8259 允许任意精度数字：超出 int64 范围时回退为 double（与 JS/cJSON 行为一致）
                std::string s(numStr);
                char *end = nullptr;
                double d = std::strtod(s.c_str(), &end);
                if (end != s.c_str() + s.size())
                {
                    return std::unexpected(errorAt("Malformed integer number"));
                }
                return Value(d);
            }
            if (ec != std::errc())
            {
                return std::unexpected(errorAt("Malformed integer number"));
            }
            return Value(val);
        }
    };

    /**
     * @brief 解析 JSON 文本为 Value 对象
     */
    [[nodiscard]] inline std::expected<Value, std::string> parse(std::string_view json)
    {
        Parser p(json);
        return p.parse();
    }

    /**
     * @brief 返回当前位置的合法 UTF-8 序列长度；非法字节返回 0。
     */
    [[nodiscard]] inline size_t validUtf8SequenceLength(std::string_view s, size_t i) noexcept
    {
        const auto byte = [&s](size_t pos) { return static_cast<uint8_t>(s[pos]); };
        const uint8_t b0 = byte(i);
        const size_t remaining = s.size() - i;
        if (b0 < 0x80)
        {
            return 1;
        }
        if (b0 >= 0xC2 && b0 <= 0xDF)
        {
            return remaining >= 2 && (byte(i + 1) & 0xC0) == 0x80 ? 2 : 0;
        }
        if (b0 >= 0xE0 && b0 <= 0xEF && remaining >= 3)
        {
            const uint8_t b1 = byte(i + 1);
            const uint8_t b2 = byte(i + 2);
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 ||
                (b0 == 0xE0 && b1 < 0xA0) || (b0 == 0xED && b1 >= 0xA0))
            {
                return 0;
            }
            return 3;
        }
        if (b0 >= 0xF0 && b0 <= 0xF4 && remaining >= 4)
        {
            const uint8_t b1 = byte(i + 1);
            if ((b1 & 0xC0) != 0x80 || (byte(i + 2) & 0xC0) != 0x80 || (byte(i + 3) & 0xC0) != 0x80 ||
                (b0 == 0xF0 && b1 < 0x90) || (b0 == 0xF4 && b1 > 0x8F))
            {
                return 0;
            }
            return 4;
        }
        return 0;
    }

    /**
     * @brief Escape JSON string syntax and replace malformed UTF-8 with U+FFFD.
     */
    [[nodiscard]] inline std::string escape(std::string_view s)
    {
        std::string out;
        out.reserve(s.size() + 8);
        for (size_t i = 0; i < s.size();)
        {
            const char c = s[i];
            if (static_cast<unsigned char>(c) >= 0x80)
            {
                const size_t length = validUtf8SequenceLength(s, i);
                if (length == 0)
                {
                    out.append("\\uFFFD");
                    ++i;
                    continue;
                }
                out.append(s.substr(i, length));
                i += length;
                continue;
            }
            switch (c)
            {
            case '"':
                out.append("\\\"");
                break;
            case '\\':
                out.append("\\\\");
                break;
            case '\b':
                out.append("\\b");
                break;
            case '\f':
                out.append("\\f");
                break;
            case '\n':
                out.append("\\n");
                break;
            case '\r':
                out.append("\\r");
                break;
            case '\t':
                out.append("\\t");
                break;
            default:
                if (static_cast<unsigned char>(c) < 0x20)
                {
                    char buf[8]{};
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned char>(c));
                    out.append(buf);
                }
                else
                {
                    out.push_back(c);
                }
                break;
            }
            ++i;
        }
        return out;
    }

    /**
     * @brief 返回带双引号且已转义的 JSON 字符串字面量
     */
    [[nodiscard]] inline std::string quote(std::string_view s)
    {
        std::string out;
        out.reserve(s.size() + 2);
        out.push_back('"');
        out.append(escape(s));
        out.push_back('"');
        return out;
    }

    /**
     * @brief 追加一个 "key": value 形式的 JSON 成员（value 需调用方已序列化好）
     */
    inline void appendMember(std::string &out, std::string_view key, std::string_view rawValue, bool *first)
    {
        if (first != nullptr && !*first)
        {
            out.push_back(',');
        }
        out.append(quote(key));
        out.push_back(':');
        out.append(rawValue);
        if (first != nullptr)
        {
            *first = false;
        }
    }

    /**
     * @brief 将 Value 序列化为规范化 JSON 字符串（Object 按键字典序输出，便于稳定指纹与判重）
     */
    inline void dumpInto(const Value &v, std::string &out)
    {
        if (v.isNull())
        {
            out.append("null");
        }
        else if (v.isBool())
        {
            out.append(v.asBool() ? "true" : "false");
        }
        else if (v.isInt())
        {
            out.append(std::to_string(v.asInt()));
        }
        else if (v.isDouble())
        {
            char buf[64]{};
            auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v.asDouble());
            if (ec == std::errc())
            {
                out.append(buf, static_cast<size_t>(ptr - buf));
            }
            else
            {
                out.append("0");
            }
        }
        else if (v.isString())
        {
            out.append(quote(v.asString()));
        }
        else if (v.isArray())
        {
            out.push_back('[');
            const auto &arr = v.asArray();
            for (size_t i = 0; i < arr.size(); ++i)
            {
                if (i != 0)
                    out.push_back(',');
                dumpInto(arr[i], out);
            }
            out.push_back(']');
        }
        else if (v.isObject())
        {
            out.push_back('{');
            bool first = true;
            for (const auto &[k, val] : v.asObject())
            {
                if (!first)
                    out.push_back(',');
                first = false;
                out.append(quote(k));
                out.push_back(':');
                dumpInto(val, out);
            }
            out.push_back('}');
        }
    }

    [[nodiscard]] inline std::string dump(const Value &v)
    {
        std::string out;
        dumpInto(v, out);
        return out;
    }

} // namespace mynet::json
