#pragma once

/**
 * @file agentTools.hpp
 * @brief Agent 工具系统与并发批调度器。
 *
 * 设计融合：
 *  - 复用 agentSafety.hpp (工作区沙箱、Command Safety、环境变量清洗、可取消子进程)
 *  - WebFetch 专用 HTTP/HTTPS 请求与 SSRF 校验收敛在 agentTools/webFetch.hpp
 *  - 复用 http/outbound.hpp 的连接运行时与 Reactor/Proactor 注入钩子
 *  - Codewhale spillover head+tail 截断与无异常 glob 匹配
 *  - deepseek-harness 并行只读批执行 / 写操作独占屏障 / 按模型原始顺序提交 / 取消补全配对结果
 *  - termagent Risk 分级与会话级 ApproveFn 门禁
 */

#include "agentSafety.hpp"
#include "agentSession.hpp"
#include "agentTools/webFetch.hpp"
#include "agentTypes.hpp"
#include "config/json.hpp"
#include "http/outbound.hpp"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <sstream>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace mynet::agent
{

    namespace detail
    {
        [[nodiscard]] inline std::expected<std::filesystem::path, std::string>
        resolveInRoot(const std::string &root, std::string_view userPath)
        {
            return safety::resolveInRoot(root, userPath);
        }

        [[nodiscard]] inline size_t clampUtf8Start(std::string_view s, size_t pos) noexcept
        {
            while (pos > 0 && (static_cast<unsigned char>(s[pos]) & 0xC0u) == 0x80u)
            {
                --pos;
            }
            return pos;
        }

        [[nodiscard]] inline size_t clampUtf8End(std::string_view s, size_t pos) noexcept
        {
            if (pos >= s.size())
            {
                return s.size();
            }
            while (pos < s.size() && (static_cast<unsigned char>(s[pos]) & 0xC0u) == 0x80u)
            {
                ++pos;
            }
            return pos;
        }

        /// @brief Codewhale 风格头尾双保溢出截断（保障超长工具输出不炸毁上下文同时保留报错尾部）
        [[nodiscard]] inline std::string truncateSpillover(std::string_view text, size_t limitBytes)
        {
            if (limitBytes == 0 || text.size() <= limitBytes)
            {
                return std::string(text);
            }
            if (limitBytes < 128)
            {
                return std::string(text.substr(0, clampUtf8Start(text, limitBytes)));
            }
            const size_t headBytes = clampUtf8Start(text, (limitBytes * 45) / 100);
            const size_t tailWant = (limitBytes * 45) / 100;
            const size_t tailStart = clampUtf8End(text, text.size() - std::min(tailWant, text.size()));
            if (headBytes >= tailStart)
            {
                return std::string(text);
            }
            const size_t omitted = tailStart - headBytes;
            std::string out;
            out.reserve(headBytes + (text.size() - tailStart) + 96);
            out.append(text.substr(0, headBytes));
            out.append("\n\n...[truncated ");
            out.append(std::to_string(omitted));
            out.append(" bytes; showing head and tail]...\n\n");
            out.append(text.substr(tailStart));
            return out;
        }

        /// @brief 无正则异常风险的通配符匹配，支持 `*`、`?` 与 `**` 跨目录通配
        [[nodiscard]] inline bool globMatch(std::string_view pattern, std::string_view text) noexcept
        {
            size_t pi = 0;
            size_t ti = 0;
            size_t starPat = std::string_view::npos;
            size_t starTxt = 0;
            bool starCrossDir = false;

            while (ti < text.size())
            {
                if (pi + 1 < pattern.size() && pattern[pi] == '*' && pattern[pi + 1] == '*')
                {
                    while (pi < pattern.size() && pattern[pi] == '*')
                    {
                        ++pi;
                    }
                    if (pi < pattern.size() && pattern[pi] == '/')
                    {
                        ++pi;
                    }
                    starPat = pi;
                    starTxt = ti;
                    starCrossDir = true;
                }
                else if (pi < pattern.size() && pattern[pi] == '*')
                {
                    ++pi;
                    starPat = pi;
                    starTxt = ti;
                    starCrossDir = false;
                }
                else if (pi < pattern.size() && (pattern[pi] == '?' ? text[ti] != '/' : pattern[pi] == text[ti]))
                {
                    ++pi;
                    ++ti;
                }
                else if (starPat != std::string_view::npos && (starCrossDir || text[starTxt] != '/'))
                {
                    ++starTxt;
                    ti = starTxt;
                    pi = starPat;
                }
                else
                {
                    return false;
                }
            }
            while (pi < pattern.size() && (pattern[pi] == '*' || (pattern[pi] == '/' && pi > 0 && pattern[pi - 1] == '*')))
            {
                ++pi;
            }
            return pi == pattern.size();
        }

        [[nodiscard]] inline bool icontains(std::string_view haystack, std::string_view needle) noexcept
        {
            if (needle.empty())
            {
                return true;
            }
            if (haystack.size() < needle.size())
            {
                return false;
            }
            for (size_t i = 0; i + needle.size() <= haystack.size(); ++i)
            {
                bool eq = true;
                for (size_t j = 0; j < needle.size(); ++j)
                {
                    if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
                        std::tolower(static_cast<unsigned char>(needle[j])))
                    {
                        eq = false;
                        break;
                    }
                }
                if (eq)
                {
                    return true;
                }
            }
            return false;
        }

        [[nodiscard]] inline bool looksBinary(std::string_view sample) noexcept
        {
            const size_t n = std::min<size_t>(sample.size(), 512);
            for (size_t i = 0; i < n; ++i)
            {
                if (sample[i] == '\0')
                {
                    return true;
                }
            }
            return false;
        }
    } // namespace detail

    enum class TodoStatus
    {
        Pending,
        InProgress,
        Completed,
    };

    struct TodoItem
    {
        std::string id{};
        std::string content{};
        TodoStatus status{TodoStatus::Pending};
    };

    struct ToolCtx
    {
        std::string root{"."};
        std::vector<TodoItem> todos{};
        size_t toolSpilloverLimit{32768};
        std::stop_token stopToken{};
        handler::HandlerOutboundHttp::ClientLoopHooks loopHooks{};
        std::string toolOutbound{};
    };

    struct Tool
    {
        virtual ~Tool() = default;
        [[nodiscard]] virtual std::string_view name() const noexcept = 0;
        [[nodiscard]] virtual std::string_view description() const noexcept = 0;
        [[nodiscard]] virtual std::string_view parametersSchema() const noexcept = 0;
        [[nodiscard]] virtual bool isReadOnly(const json::Value &args) const noexcept
        {
            (void)args;
            return false;
        }
        [[nodiscard]] virtual bool supportsParallel(const json::Value &args) const noexcept
        {
            return isReadOnly(args);
        }
        [[nodiscard]] virtual Risk risk(const json::Value &args) const noexcept
        {
            return isReadOnly(args) ? Risk::Low : Risk::Medium;
        }
        [[nodiscard]] virtual std::string summarize(const json::Value &args) const
        {
            return std::string(name()) + "(" + json::dump(args) + ")";
        }
        [[nodiscard]] virtual std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &ctx) = 0;
    };

    // =========================================================================
    // Concrete Built-in Tools
    // =========================================================================

    class ReadTool final : public Tool
    {
    public:
        [[nodiscard]] std::string_view name() const noexcept override { return "read"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Read text file contents with line numbers inside the workspace root.";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"path":{"type":"string"},"offset":{"type":"integer"},"limit":{"type":"integer"}},"required":["path"]})";
        }
        [[nodiscard]] bool isReadOnly(const json::Value &) const noexcept override { return true; }
        [[nodiscard]] std::string summarize(const json::Value &args) const override
        {
            return "read " + std::string(args["path"].asString(""));
        }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &ctx) override
        {
            const std::string_view path = args["path"].asString("");
            if (path.empty())
            {
                return std::unexpected("missing `path`");
            }
            auto resolved = safety::resolveInRoot(ctx.root, path);
            if (!resolved)
            {
                return std::unexpected(resolved.error());
            }
            std::error_code ec;
            if (!std::filesystem::exists(*resolved, ec) || ec)
            {
                return std::unexpected("file does not exist: " + std::string(path));
            }
            if (std::filesystem::is_directory(*resolved, ec))
            {
                return std::unexpected("path is a directory: " + std::string(path));
            }

            std::ifstream in(*resolved, std::ios::binary);
            if (!in)
            {
                return std::unexpected("cannot open file: " + std::string(path));
            }

            const int64_t rawOffset = args["offset"].asInt(1);
            const size_t offset = rawOffset <= 1 ? 1 : static_cast<size_t>(rawOffset);
            const int64_t rawLimit = args["limit"].asInt(200);
            const size_t limit = rawLimit <= 0 ? 200 : static_cast<size_t>(std::min<int64_t>(rawLimit, 2000));

            std::string line;
            size_t lineNo = 0;
            size_t emitted = 0;
            std::string out;
            bool checkedBin = false;

            while (std::getline(in, line))
            {
                if (!checkedBin)
                {
                    checkedBin = true;
                    if (detail::looksBinary(line))
                    {
                        return std::unexpected("binary file cannot be read as text: " + std::string(path));
                    }
                }
                if (!line.empty() && line.back() == '\r')
                {
                    line.pop_back();
                }
                ++lineNo;
                if (lineNo < offset)
                {
                    continue;
                }
                if (emitted >= limit)
                {
                    continue;
                }
                out += std::to_string(lineNo);
                out += "| ";
                out += line;
                out += '\n';
                ++emitted;
            }
            if (lineNo == 0)
            {
                return "(empty file)\n";
            }
            if (emitted == 0)
            {
                return std::unexpected("offset " + std::to_string(offset) + " exceeds file length (" +
                                       std::to_string(lineNo) + " lines)");
            }
            if (offset + emitted - 1 < lineNo)
            {
                out += "... (" + std::to_string(lineNo - (offset + emitted - 1)) + " more lines)\n";
            }
            return detail::truncateSpillover(out, ctx.toolSpilloverLimit);
        }
    };

    class WriteTool final : public Tool
    {
    public:
        [[nodiscard]] std::string_view name() const noexcept override { return "write"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Create or overwrite a file inside the workspace root.";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]})";
        }
        [[nodiscard]] std::string summarize(const json::Value &args) const override
        {
            return "write " + std::string(args["path"].asString(""));
        }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &ctx) override
        {
            const std::string_view path = args["path"].asString("");
            if (path.empty())
            {
                return std::unexpected("missing `path`");
            }
            const auto *contentVal = args.get("content");
            if (contentVal == nullptr || !contentVal->isString())
            {
                return std::unexpected("missing string `content`");
            }
            const std::string_view content = contentVal->asString("");

            auto resolved = safety::resolveInRoot(ctx.root, path);
            if (!resolved)
            {
                return std::unexpected(resolved.error());
            }

            std::error_code ec;
            if (!resolved->parent_path().empty())
            {
                std::filesystem::create_directories(resolved->parent_path(), ec);
                if (ec)
                {
                    return std::unexpected("cannot create parent directory: " + ec.message());
                }
            }
            std::ofstream out(*resolved, std::ios::binary | std::ios::trunc);
            if (!out)
            {
                return std::unexpected("cannot write file: " + std::string(path));
            }
            out.write(content.data(), static_cast<std::streamsize>(content.size()));
            if (!out)
            {
                return std::unexpected("write failed: " + std::string(path));
            }
            return "wrote " + std::to_string(content.size()) + " bytes to " + std::string(path);
        }
    };

    class EditTool final : public Tool
    {
    public:
        [[nodiscard]] std::string_view name() const noexcept override { return "edit"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Replace exact text in a workspace file (requires unique match unless replace_all is true).";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"path":{"type":"string"},"old_string":{"type":"string"},"new_string":{"type":"string"},"replace_all":{"type":"boolean"}},"required":["path","old_string","new_string"]})";
        }
        [[nodiscard]] std::string summarize(const json::Value &args) const override
        {
            return "edit " + std::string(args["path"].asString(""));
        }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &ctx) override
        {
            const std::string_view path = args["path"].asString("");
            if (path.empty())
            {
                return std::unexpected("missing `path`");
            }
            const auto *oldVal = args.get("old_string");
            if (oldVal == nullptr)
            {
                oldVal = args.get("oldString");
            }
            const auto *newVal = args.get("new_string");
            if (newVal == nullptr)
            {
                newVal = args.get("newString");
            }
            if (oldVal == nullptr || !oldVal->isString() || newVal == nullptr || !newVal->isString())
            {
                return std::unexpected("missing `old_string` / `new_string`");
            }
            const std::string_view oldStr = oldVal->asString("");
            const std::string_view newStr = newVal->asString("");
            if (oldStr.empty())
            {
                return std::unexpected("`old_string` cannot be empty");
            }
            const bool replaceAll = args["replace_all"].asBool(args["replaceAll"].asBool(false));

            auto resolved = safety::resolveInRoot(ctx.root, path);
            if (!resolved)
            {
                return std::unexpected(resolved.error());
            }
            std::ifstream in(*resolved, std::ios::binary);
            if (!in)
            {
                return std::unexpected("cannot open file: " + std::string(path));
            }
            std::ostringstream ss;
            ss << in.rdbuf();
            std::string body = ss.str();

            size_t count = 0;
            size_t pos = 0;
            while ((pos = body.find(oldStr, pos)) != std::string::npos)
            {
                ++count;
                pos += oldStr.size();
            }
            if (count == 0)
            {
                return std::unexpected("`old_string` not found in " + std::string(path));
            }
            if (count > 1 && !replaceAll)
            {
                return std::unexpected("`old_string` matched " + std::to_string(count) +
                                       " times; pass replace_all=true or provide more context");
            }

            std::string updated;
            updated.reserve(body.size() + count * (newStr.size() > oldStr.size() ? (newStr.size() - oldStr.size()) : 0));
            pos = 0;
            size_t replaced = 0;
            while (true)
            {
                const size_t hit = body.find(oldStr, pos);
                if (hit == std::string::npos)
                {
                    updated.append(body, pos, body.size() - pos);
                    break;
                }
                updated.append(body, pos, hit - pos);
                updated.append(newStr);
                pos = hit + oldStr.size();
                ++replaced;
                if (!replaceAll)
                {
                    updated.append(body, pos, body.size() - pos);
                    break;
                }
            }

            std::ofstream out(*resolved, std::ios::binary | std::ios::trunc);
            if (!out)
            {
                return std::unexpected("cannot write file: " + std::string(path));
            }
            out.write(updated.data(), static_cast<std::streamsize>(updated.size()));
            if (!out)
            {
                return std::unexpected("write failed: " + std::string(path));
            }
            return "replaced " + std::to_string(replaced) + " occurrence(s) in " + std::string(path);
        }
    };

    class LsTool final : public Tool
    {
    public:
        [[nodiscard]] std::string_view name() const noexcept override { return "ls"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "List files and directories inside a workspace path.";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"path":{"type":"string"}}})";
        }
        [[nodiscard]] bool isReadOnly(const json::Value &) const noexcept override { return true; }
        [[nodiscard]] std::string summarize(const json::Value &args) const override
        {
            return "ls " + std::string(args["path"].asString("."));
        }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &ctx) override
        {
            const std::string_view path = args["path"].asString(".");
            auto resolved = safety::resolveInRoot(ctx.root, path);
            if (!resolved)
            {
                return std::unexpected(resolved.error());
            }
            std::error_code ec;
            if (!std::filesystem::exists(*resolved, ec) || ec)
            {
                return std::unexpected("path does not exist: " + std::string(path));
            }
            if (!std::filesystem::is_directory(*resolved, ec))
            {
                return resolved->filename().string() + "\n";
            }

            std::vector<std::string> entries;
            for (std::filesystem::directory_iterator it(*resolved, ec), end; it != end && !ec; it.increment(ec))
            {
                const auto &ent = *it;
                std::string label = ent.path().filename().string();
                std::error_code tec;
                if (ent.is_directory(tec))
                {
                    label += "/";
                }
                else if (ent.is_regular_file(tec))
                {
                    const auto sz = ent.file_size(tec);
                    if (!tec)
                    {
                        label += " (" + std::to_string(sz) + "B)";
                    }
                }
                entries.push_back(std::move(label));
                if (entries.size() >= 500)
                {
                    break;
                }
            }
            std::sort(entries.begin(), entries.end());
            if (entries.empty())
            {
                return "(empty directory)\n";
            }
            std::string out;
            for (const auto &e : entries)
            {
                out += e;
                out += '\n';
            }
            return detail::truncateSpillover(out, ctx.toolSpilloverLimit);
        }
    };

    class GrepTool final : public Tool
    {
    public:
        [[nodiscard]] std::string_view name() const noexcept override { return "grep"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Search for a text pattern recursively under a workspace path.";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"pattern":{"type":"string"},"path":{"type":"string"},"glob":{"type":"string"},"ignore_case":{"type":"boolean"},"max_results":{"type":"integer"}},"required":["pattern"]})";
        }
        [[nodiscard]] bool isReadOnly(const json::Value &) const noexcept override { return true; }
        [[nodiscard]] std::string summarize(const json::Value &args) const override
        {
            return "grep " + std::string(args["pattern"].asString(""));
        }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &ctx) override
        {
            const std::string_view pattern = args["pattern"].asString("");
            if (pattern.empty())
            {
                return std::unexpected("missing `pattern`");
            }
            const std::string_view path = args["path"].asString(".");
            const std::string_view fileGlob = args["glob"].asString("");
            const bool ignoreCase = args["ignore_case"].asBool(args["case_insensitive"].asBool(false));
            const size_t maxResults = static_cast<size_t>(
                std::clamp<int64_t>(args["max_results"].asInt(100), 1, 1000));

            auto resolved = safety::resolveInRoot(ctx.root, path);
            if (!resolved)
            {
                return std::unexpected(resolved.error());
            }
            std::error_code ec;
            if (!std::filesystem::exists(*resolved, ec) || ec)
            {
                return std::unexpected("path does not exist: " + std::string(path));
            }
            std::filesystem::path rootAbs = std::filesystem::canonical(ctx.root, ec);
            if (ec)
            {
                rootAbs = std::filesystem::absolute(ctx.root, ec);
            }

            std::vector<std::filesystem::path> files;
            if (std::filesystem::is_regular_file(*resolved, ec))
            {
                files.push_back(*resolved);
            }
            else
            {
                for (std::filesystem::recursive_directory_iterator it(*resolved, ec), end; it != end && !ec;
                     it.increment(ec))
                {
                    if (ctx.stopToken.stop_requested())
                    {
                        return std::unexpected("grep cancelled");
                    }
                    const std::string fname = it->path().filename().string();
                    if (it->is_directory(ec) && (fname == ".git" || fname == "node_modules" || fname == ".cache"))
                    {
                        it.disable_recursion_pending();
                        continue;
                    }
                    if (!it->is_regular_file(ec))
                    {
                        continue;
                    }
                    if (!fileGlob.empty())
                    {
                        const std::string rel = it->path().lexically_relative(rootAbs).generic_string();
                        if (!detail::globMatch(fileGlob, rel) && !detail::globMatch(fileGlob, fname))
                        {
                            continue;
                        }
                    }
                    files.push_back(it->path());
                    if (files.size() >= 10000)
                    {
                        break;
                    }
                }
            }
            std::sort(files.begin(), files.end());

            std::string out;
            size_t matches = 0;
            for (const auto &f : files)
            {
                if (ctx.stopToken.stop_requested())
                {
                    return std::unexpected("grep cancelled");
                }
                std::ifstream in(f, std::ios::binary);
                if (!in)
                {
                    continue;
                }
                const std::string rel = f.lexically_relative(rootAbs).generic_string();
                std::string line;
                size_t lineNo = 0;
                bool checkedBin = false;
                while (std::getline(in, line))
                {
                    if (!checkedBin)
                    {
                        checkedBin = true;
                        if (detail::looksBinary(line))
                        {
                            break;
                        }
                    }
                    ++lineNo;
                    const bool hit = ignoreCase ? detail::icontains(line, pattern)
                                                : (line.find(pattern) != std::string::npos);
                    if (hit)
                    {
                        if (!line.empty() && line.back() == '\r')
                        {
                            line.pop_back();
                        }
                        if (line.size() > 300)
                        {
                            line.resize(300);
                            line += "...";
                        }
                        out += rel;
                        out += ':';
                        out += std::to_string(lineNo);
                        out += ": ";
                        out += line;
                        out += '\n';
                        if (++matches >= maxResults)
                        {
                            out += "... (truncated at max_results)\n";
                            return detail::truncateSpillover(out, ctx.toolSpilloverLimit);
                        }
                    }
                }
            }
            if (matches == 0)
            {
                return "(no matches)\n";
            }
            return detail::truncateSpillover(out, ctx.toolSpilloverLimit);
        }
    };

    class GlobTool final : public Tool
    {
    public:
        [[nodiscard]] std::string_view name() const noexcept override { return "glob"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Find files inside workspace matching a glob pattern (*, ?, **).";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"pattern":{"type":"string"},"path":{"type":"string"}},"required":["pattern"]})";
        }
        [[nodiscard]] bool isReadOnly(const json::Value &) const noexcept override { return true; }
        [[nodiscard]] std::string summarize(const json::Value &args) const override
        {
            return "glob " + std::string(args["pattern"].asString(""));
        }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &ctx) override
        {
            const std::string_view pattern = args["pattern"].asString("");
            if (pattern.empty())
            {
                return std::unexpected("missing `pattern`");
            }
            const std::string_view path = args["path"].asString(".");
            auto resolved = safety::resolveInRoot(ctx.root, path);
            if (!resolved)
            {
                return std::unexpected(resolved.error());
            }
            std::error_code ec;
            if (!std::filesystem::exists(*resolved, ec) || ec)
            {
                return std::unexpected("path does not exist: " + std::string(path));
            }
            std::filesystem::path rootAbs = std::filesystem::canonical(ctx.root, ec);
            if (ec)
            {
                rootAbs = std::filesystem::absolute(ctx.root, ec);
            }

            std::vector<std::string> hits;
            const bool hasSlash = pattern.find('/') != std::string_view::npos;
            for (std::filesystem::recursive_directory_iterator it(*resolved, ec), end; it != end && !ec; it.increment(ec))
            {
                if (ctx.stopToken.stop_requested())
                {
                    return std::unexpected("glob cancelled");
                }
                const std::string fname = it->path().filename().string();
                if (it->is_directory(ec) && (fname == ".git" || fname == "node_modules"))
                {
                    it.disable_recursion_pending();
                    continue;
                }
                if (!it->is_regular_file(ec))
                {
                    continue;
                }
                const std::string rel = it->path().lexically_relative(rootAbs).generic_string();
                const std::string relBase = it->path().lexically_relative(*resolved).generic_string();
                const bool matched = hasSlash
                                         ? (detail::globMatch(pattern, rel) || detail::globMatch(pattern, relBase))
                                         : detail::globMatch(pattern, fname);
                if (matched)
                {
                    hits.push_back(rel);
                    if (hits.size() >= 1000)
                    {
                        break;
                    }
                }
            }
            std::sort(hits.begin(), hits.end());
            if (hits.empty())
            {
                return "(no matches)\n";
            }
            std::string out;
            for (const auto &h : hits)
            {
                out += h;
                out += '\n';
            }
            return detail::truncateSpillover(out, ctx.toolSpilloverLimit);
        }
    };

    namespace detail
    {
        /// @brief 长耗时 Bash 命令后台巡检表：到达检查窗口不强杀进程，转入后台供模型巡检/继续等待/主动终止
        class BashJobManager
        {
        public:
            static constexpr int kDefaultCheckIntervalMs = 30000;
            static constexpr size_t kMaxCaptureBytes = 64 * 1024;

            struct Job
            {
                std::string id{};
                std::string command{};
                pid_t pid{-1};
                int readFd{-1};
                std::chrono::steady_clock::time_point startTime{};
                std::chrono::steady_clock::time_point lastOutputTime{};
                std::string output{};
                bool truncated{false};
                bool exited{false};
                int exitCode{-1};
                bool killed{false};
                std::mutex mu{};

                ~Job() { closeFd(); }

                void closeFd() noexcept
                {
                    if (readFd >= 0)
                    {
                        ::close(readFd);
                        readFd = -1;
                    }
                }

                void drainNonBlocking()
                {
                    if (readFd < 0)
                        return;
                    char buf[4096];
                    while (true)
                    {
                        const ssize_t n = ::read(readFd, buf, sizeof(buf));
                        if (n > 0)
                        {
                            lastOutputTime = std::chrono::steady_clock::now();
                            if (output.size() < kMaxCaptureBytes)
                            {
                                const size_t avail = kMaxCaptureBytes - output.size();
                                if (static_cast<size_t>(n) <= avail)
                                {
                                    output.append(buf, static_cast<size_t>(n));
                                }
                                else
                                {
                                    output.append(buf, avail);
                                    truncated = true;
                                }
                            }
                            else
                            {
                                truncated = true;
                            }
                        }
                        else if (n == 0)
                        {
                            closeFd();
                            break;
                        }
                        else
                        {
                            if (errno == EINTR)
                                continue;
                            break;
                        }
                    }
                }

                void reapNonBlocking()
                {
                    if (exited || pid <= 0)
                        return;
                    int status = 0;
                    const pid_t r = ::waitpid(pid, &status, WNOHANG);
                    if (r == pid)
                    {
                        drainNonBlocking();
                        closeFd();
                        exited = true;
                        exitCode = WIFEXITED(status) ? WEXITSTATUS(status)
                                                     : (WIFSIGNALED(status) ? (128 + WTERMSIG(status)) : -1);
                    }
                }

                void terminate()
                {
                    if (!exited && pid > 0)
                    {
                        killed = true;
                        ::kill(-pid, SIGTERM);
                        for (int i = 0; i < 10; ++i)
                        {
                            reapNonBlocking();
                            if (exited)
                                return;
                            std::this_thread::sleep_for(std::chrono::milliseconds(20));
                        }
                        ::kill(-pid, SIGKILL);
                        int status = 0;
                        ::waitpid(pid, &status, 0);
                        drainNonBlocking();
                        closeFd();
                        exited = true;
                        exitCode = WIFEXITED(status) ? WEXITSTATUS(status)
                                                     : (WIFSIGNALED(status) ? (128 + WTERMSIG(status)) : -1);
                    }
                }

                [[nodiscard]] std::string formatSnapshot() const
                {
                    const auto now = std::chrono::steady_clock::now();
                    const auto elapsedS =
                        std::chrono::duration_cast<std::chrono::seconds>(now - startTime).count();
                    const auto idleS =
                        std::chrono::duration_cast<std::chrono::seconds>(now - lastOutputTime).count();
                    std::string out;
                    if (exited)
                    {
                        out = "[exit " + std::to_string(exitCode) + "] job_id=" + id +
                              " elapsed=" + std::to_string(elapsedS) + "s\n";
                    }
                    else
                    {
                        out = "[running] job_id=" + id + " elapsed=" + std::to_string(elapsedS) +
                              "s idle=" + std::to_string(idleS) +
                              "s (still running; call bash with action=\"wait\"/\"status\" to inspect or "
                              "action=\"kill\" to stop)\n";
                    }
                    if (!output.empty())
                    {
                        out += output;
                        if (truncated)
                            out += "\n...[truncated]";
                    }
                    return out;
                }
            };

            static BashJobManager &instance() noexcept
            {
                static BashJobManager inst;
                return inst;
            }

            [[nodiscard]] std::expected<std::shared_ptr<Job>, std::string>
            spawn(std::string_view command, std::string_view cwd)
            {
                auto scrubbedEnv = safety::buildScrubbedEnv();
                std::vector<char *> envp;
                envp.reserve(scrubbedEnv.size() + 1);
                for (auto &e : scrubbedEnv)
                {
                    envp.push_back(e.data());
                }
                envp.push_back(nullptr);

                int pipeFd[2]{-1, -1};
                if (::pipe2(pipeFd, O_CLOEXEC) != 0)
                {
                    return std::unexpected("failed to create pipe");
                }
                const pid_t pid = ::fork();
                if (pid < 0)
                {
                    ::close(pipeFd[0]);
                    ::close(pipeFd[1]);
                    return std::unexpected("failed to fork");
                }
                if (pid == 0)
                {
                    ::setpgid(0, 0);
                    ::close(pipeFd[0]);
                    ::dup2(pipeFd[1], STDOUT_FILENO);
                    ::dup2(pipeFd[1], STDERR_FILENO);
                    ::close(pipeFd[1]);
                    if (!cwd.empty())
                    {
                        std::string dir(cwd);
                        [[maybe_unused]] int ch = ::chdir(dir.c_str());
                    }
                    std::string cmdStr(command);
                    ::execle("/bin/bash", "bash", "-c", cmdStr.c_str(), static_cast<char *>(nullptr), envp.data());
                    _exit(127);
                }

                ::setpgid(pid, pid);
                ::close(pipeFd[1]);
                const int flags = ::fcntl(pipeFd[0], F_GETFL, 0);
                if (flags >= 0)
                {
                    ::fcntl(pipeFd[0], F_SETFL, flags | O_NONBLOCK);
                }

                auto job = std::make_shared<Job>();
                const auto now = std::chrono::steady_clock::now();
                job->command = std::string(command);
                job->pid = pid;
                job->readFd = pipeFd[0];
                job->startTime = now;
                job->lastOutputTime = now;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    job->id = "j" + std::to_string(++nextId_);
                    jobs_[job->id] = job;
                }
                return job;
            }

            [[nodiscard]] std::shared_ptr<Job> find(std::string_view id)
            {
                std::lock_guard<std::mutex> lk(mu_);
                auto it = jobs_.find(std::string(id));
                return (it != jobs_.end()) ? it->second : nullptr;
            }

            void erase(std::string_view id)
            {
                std::lock_guard<std::mutex> lk(mu_);
                jobs_.erase(std::string(id));
            }

            [[nodiscard]] std::string waitFor(const std::shared_ptr<Job> &job, int waitMs,
                                              std::stop_token stopToken)
            {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(waitMs);
                while (true)
                {
                    {
                        std::lock_guard<std::mutex> lk(job->mu);
                        job->drainNonBlocking();
                        job->reapNonBlocking();
                        if (job->exited)
                        {
                            std::string out = job->formatSnapshot();
                            erase(job->id);
                            return out;
                        }
                        if (stopToken.stop_requested())
                        {
                            job->terminate();
                            std::string out = job->formatSnapshot();
                            erase(job->id);
                            return out;
                        }
                    }
                    const auto now = std::chrono::steady_clock::now();
                    if (now >= deadline)
                    {
                        std::lock_guard<std::mutex> lk(job->mu);
                        return job->formatSnapshot();
                    }
                    const auto slice = std::min<int64_t>(
                        100, std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
                    int rfd = -1;
                    {
                        std::lock_guard<std::mutex> lk(job->mu);
                        rfd = job->readFd;
                    }
                    if (rfd >= 0)
                    {
                        pollfd pfd{.fd = rfd, .events = POLLIN, .revents = 0};
                        ::poll(&pfd, 1, static_cast<int>(std::max<int64_t>(1, slice)));
                    }
                    else
                    {
                        std::this_thread::sleep_for(std::chrono::milliseconds(std::max<int64_t>(1, slice)));
                    }
                }
            }

        private:
            std::mutex mu_{};
            uint64_t nextId_{0};
            std::unordered_map<std::string, std::shared_ptr<Job>> jobs_{};
        };
    } // namespace detail

    class BashTool final : public Tool
    {
    public:
        [[nodiscard]] std::string_view name() const noexcept override { return "bash"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Run a Bash command in workspace root with scrubbed environment. Long-running commands are NOT "
                   "killed automatically; after check_interval_ms they continue in the background and return a job_id "
                   "so you can inspect/wait/kill with action=\"status\"|\"wait\"|\"kill\".";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"action":{"type":"string","enum":["run","status","wait","kill"]},"command":{"type":"string"},"job_id":{"type":"string"},"check_interval_ms":{"type":"integer"}}})";
        }
        [[nodiscard]] bool isReadOnly(const json::Value &args) const noexcept override
        {
            const std::string_view act = args["action"].asString("run");
            if (act == "status" || act == "wait")
                return true;
            return safety::commandIsReadOnly(args["command"].asString(""));
        }
        [[nodiscard]] bool supportsParallel(const json::Value &) const noexcept override { return false; }
        [[nodiscard]] Risk risk(const json::Value &args) const noexcept override
        {
            const std::string_view act = args["action"].asString("run");
            if (act == "status" || act == "wait")
                return Risk::Low;
            if (act == "kill")
                return Risk::Medium;
            const std::string_view cmd = args["command"].asString("");
            if (safety::commandIsHighRisk(cmd))
            {
                return Risk::High;
            }
            return Risk::Medium;
        }
        [[nodiscard]] std::string summarize(const json::Value &args) const override
        {
            const std::string_view act = args["action"].asString("run");
            if (act != "run")
            {
                return "bash " + std::string(act) + " " + std::string(args["job_id"].asString(""));
            }
            const std::string_view cmd = args["command"].asString("");
            return "bash: " + safety::canonicalCommandPrefix(cmd) +
                   (cmd.size() > 64 ? " (...)" : "");
        }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &ctx) override
        {
            const std::string_view action = args["action"].asString("run");
            const int64_t reqCheck = args["check_interval_ms"].asInt(detail::BashJobManager::kDefaultCheckIntervalMs);
            const int checkMs = static_cast<int>(std::clamp<int64_t>(reqCheck, 100, 300000));

            if (action == "status" || action == "wait" || action == "kill")
            {
                const std::string_view jid = args["job_id"].asString("");
                if (jid.empty())
                {
                    return std::unexpected("missing `job_id`");
                }
                auto job = detail::BashJobManager::instance().find(jid);
                if (!job)
                {
                    return std::unexpected("unknown job_id: " + std::string(jid));
                }
                if (action == "status")
                {
                    std::lock_guard<std::mutex> lk(job->mu);
                    job->drainNonBlocking();
                    job->reapNonBlocking();
                    std::string out = job->formatSnapshot();
                    if (job->exited)
                        detail::BashJobManager::instance().erase(jid);
                    return detail::truncateSpillover(out, ctx.toolSpilloverLimit);
                }
                if (action == "kill")
                {
                    std::string out;
                    {
                        std::lock_guard<std::mutex> lk(job->mu);
                        job->terminate();
                        out = job->formatSnapshot();
                    }
                    detail::BashJobManager::instance().erase(jid);
                    return detail::truncateSpillover(out, ctx.toolSpilloverLimit);
                }
                return detail::truncateSpillover(
                    detail::BashJobManager::instance().waitFor(job, checkMs, ctx.stopToken), ctx.toolSpilloverLimit);
            }

            const std::string_view command = args["command"].asString("");
            if (command.empty())
            {
                return std::unexpected("missing `command`");
            }
            if (safety::isPrivilegeEscalation(command))
            {
                return std::unexpected("privilege escalation commands are refused");
            }

            auto spawned = detail::BashJobManager::instance().spawn(command, ctx.root);
            if (!spawned)
            {
                return std::unexpected(spawned.error());
            }
            return detail::truncateSpillover(
                detail::BashJobManager::instance().waitFor(*spawned, checkMs, ctx.stopToken), ctx.toolSpilloverLimit);
        }
    };

    class TodoTool final : public Tool
    {
    public:
        [[nodiscard]] std::string_view name() const noexcept override { return "todo"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Manage session task checklist (list or replace todos array).";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"todos":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"content":{"type":"string"},"status":{"type":"string","enum":["pending","in_progress","completed"]}},"required":["id","content","status"]}}}})";
        }
        [[nodiscard]] bool isReadOnly(const json::Value &args) const noexcept override
        {
            return args.get("todos") == nullptr;
        }
        [[nodiscard]] bool supportsParallel(const json::Value &) const noexcept override { return false; }
        [[nodiscard]] Risk risk(const json::Value &) const noexcept override { return Risk::Low; }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &ctx) override
        {
            if (const auto *arrVal = args.get("todos"); arrVal != nullptr)
            {
                if (!arrVal->isArray())
                {
                    return std::unexpected("`todos` must be an array");
                }
                const auto &arr = arrVal->asArray();
                std::vector<TodoItem> next;
                next.reserve(arr.size());
                for (size_t i = 0; i < arr.size(); ++i)
                {
                    const auto &item = arr[i];
                    if (!item.isObject())
                    {
                        return std::unexpected("todo item must be an object");
                    }
                    TodoItem ti;
                    ti.id = std::string(item["id"].asString(std::to_string(i + 1)));
                    ti.content = std::string(item["content"].asString(""));
                    const std::string_view st = item["status"].asString("pending");
                    if (st == "in_progress")
                    {
                        ti.status = TodoStatus::InProgress;
                    }
                    else if (st == "completed")
                    {
                        ti.status = TodoStatus::Completed;
                    }
                    else
                    {
                        ti.status = TodoStatus::Pending;
                    }
                    next.push_back(std::move(ti));
                }
                ctx.todos = std::move(next);
            }

            if (ctx.todos.empty())
            {
                return "(todo list is empty)\n";
            }
            std::string out;
            for (const auto &t : ctx.todos)
            {
                const char *mark = "[ ]";
                if (t.status == TodoStatus::InProgress)
                {
                    mark = "[~]";
                }
                else if (t.status == TodoStatus::Completed)
                {
                    mark = "[x]";
                }
                out += mark;
                out += ' ';
                out += t.id;
                out += ": ";
                out += t.content;
                out += '\n';
            }
            return out;
        }
    };

    class WebfetchTool final : public Tool
    {
    public:
        [[nodiscard]] std::string_view name() const noexcept override { return "webfetch"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Fetch an HTTP/HTTPS URL through mynet non-blocking client with SSRF protection.";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"url":{"type":"string"},"method":{"type":"string"},"timeout_ms":{"type":"integer"}},"required":["url"]})";
        }
        [[nodiscard]] bool isReadOnly(const json::Value &) const noexcept override { return true; }
        [[nodiscard]] Risk risk(const json::Value &) const noexcept override { return Risk::Medium; }
        [[nodiscard]] std::string summarize(const json::Value &args) const override
        {
            return "webfetch " + std::string(args["url"].asString(""));
        }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &ctx) override
        {
            const std::string_view rawUrl = args["url"].asString("");
            if (rawUrl.empty())
            {
                return std::unexpected("missing `url`");
            }
            const std::string method(args["method"].asString("GET"));
            const int64_t timeoutMs = std::clamp<int64_t>(args["timeout_ms"].asInt(15000), 500, 60000);

            const bool explicitProxy = !ctx.toolOutbound.empty() && ctx.toolOutbound != "router" &&
                                       ctx.toolOutbound != "direct" && ctx.toolOutbound != "block";
            std::string curUrl(rawUrl);
            for (int hop = 0; hop < 4; ++hop)
            {
                if (auto ssrf = detail::ssrfCheckUrl(curUrl, !explicitProxy); !ssrf)
                {
                    return std::unexpected(ssrf.error());
                }

                detail::WebFetchRequestOptions opts;
                opts.method = method;
                opts.url = curUrl;
                opts.timeout = std::chrono::milliseconds(timeoutMs);
                opts.maxResponseBytes = 512 * 1024;
                opts.headers = {{"Accept", "text/plain, text/markdown, application/json;q=0.9, */*;q=0.8"}};
                opts.loopHooks = ctx.loopHooks;
                opts.outbound = ctx.toolOutbound;
                opts.inboundTag = "agent-tool";

                auto resp = detail::WebFetchClient::request(opts, nullptr, ctx.stopToken);
                if (!resp.error.empty())
                {
                    return std::unexpected(resp.error);
                }
                if (resp.status >= 300 && resp.status < 400)
                {
                    std::string nextLoc;
                    for (const auto &[k, v] : resp.headers)
                    {
                        if (http::iequals(k, "location"))
                        {
                            nextLoc = v;
                            break;
                        }
                    }
                    if (!nextLoc.empty() && (nextLoc.starts_with("http://") || nextLoc.starts_with("https://")))
                    {
                        curUrl = std::move(nextLoc);
                        continue;
                    }
                }
                std::string out = "HTTP " + std::to_string(resp.status) + "\n\n";
                out += resp.body;
                return detail::truncateSpillover(out, ctx.toolSpilloverLimit);
            }
            return std::unexpected("too many redirects");
        }
    };

    // =========================================================================
    // Tool Registry & Schema
    // =========================================================================

    [[nodiscard]] inline std::vector<std::unique_ptr<Tool>> makeTools()
    {
        std::vector<std::unique_ptr<Tool>> tools;
        tools.reserve(9);
        tools.push_back(std::make_unique<ReadTool>());
        tools.push_back(std::make_unique<WriteTool>());
        tools.push_back(std::make_unique<EditTool>());
        tools.push_back(std::make_unique<LsTool>());
        tools.push_back(std::make_unique<GrepTool>());
        tools.push_back(std::make_unique<GlobTool>());
        tools.push_back(std::make_unique<BashTool>());
        tools.push_back(std::make_unique<TodoTool>());
        tools.push_back(std::make_unique<WebfetchTool>());
        return tools;
    }

    [[nodiscard]] inline Tool *findTool(const std::vector<std::unique_ptr<Tool>> &tools, std::string_view name) noexcept
    {
        for (const auto &t : tools)
        {
            if (t && t->name() == name)
            {
                return t.get();
            }
        }
        return nullptr;
    }

    [[nodiscard]] inline std::string toolsSchema(const std::vector<std::unique_ptr<Tool>> &tools)
    {
        std::string out = "[";
        bool first = true;
        for (const auto &t : tools)
        {
            if (!t)
            {
                continue;
            }
            if (!first)
            {
                out += ',';
            }
            first = false;
            out += R"({"type":"function","function":{"name":)";
            out += json::quote(t->name());
            out += R"(,"description":)";
            out += json::quote(t->description());
            out += R"(,"parameters":)";
            out += t->parametersSchema();
            out += "}}";
        }
        out += ']';
        return out;
    }

    // =========================================================================
    // 并行只读 / 写屏障批调度器 (deepseek-harness tool-execution.ts + termagent)
    // =========================================================================

    struct BatchToolOutcome
    {
        std::vector<Message> toolMessages{};
        size_t executedCount{0};
        bool cancelled{false};
    };

    namespace detail
    {
        struct PreparedCall
        {
            ToolCall call{};
            Tool *tool{nullptr};
            json::Value args{};
            bool canParallel{false};
            bool accepted{false};
            bool denied{false};
            Risk risk{Risk::Low};
            std::string summary{};
            std::string output{};
            bool ok{true};
            uint64_t durationMs{0};
        };

        [[nodiscard]] inline std::string approvalCacheKey(const Tool &tool, const json::Value &args)
        {
            if (tool.name() == "bash")
            {
                return "bash:" + safety::canonicalCommandPrefix(args["command"].asString(""));
            }
            return std::string(tool.name());
        }
    } // namespace detail

    /**
     * @brief 批量执行模型返回的工具调用列表：
     *  - 执行前统一按调用顺序进行 JSON 校验与风险/审批门禁；
     *  - 连续的只读并发安全工具并行执行（最多 cfg.maxParallelToolCalls 线程）；
     *  - 写/命令/状态变更工具严格作为独占屏障顺序执行；
     *  - 即使中途取消，也为每个已宣布的 tool_call 补齐合成 tool_result 以维持对话配对完整性；
     *  - 最终严格按模型调用索引 0..N-1 提交事件与 Message::toolResult。
     */
    [[nodiscard]] inline BatchToolOutcome executeToolBatch(
        const std::vector<std::unique_ptr<Tool>> &tools, ToolCtx &ctx, const std::vector<ToolCall> &calls,
        Session &session, const AgentConfig &cfg, const ApproveFn &approveFn,
        const std::function<void(const AgentEvent &)> &emit, std::stop_token stopToken = {})
    {
        BatchToolOutcome outcome;
        if (calls.empty())
        {
            return outcome;
        }

        std::vector<detail::PreparedCall> prepared(calls.size());
        for (size_t i = 0; i < calls.size(); ++i)
        {
            auto &pc = prepared[i];
            pc.call = calls[i];
            pc.tool = findTool(tools, pc.call.name);
            if (pc.tool == nullptr)
            {
                pc.ok = false;
                pc.output = "error: unknown tool `" + pc.call.name + "`";
                continue;
            }
            const std::string_view rawArgs = pc.call.arguments.empty() ? "{}" : std::string_view(pc.call.arguments);
            auto parsed = json::Parser(rawArgs).parse();
            if (!parsed || !parsed->isObject())
            {
                pc.ok = false;
                pc.output = "error: invalid tool arguments JSON";
                continue;
            }
            pc.args = std::move(*parsed);
            pc.risk = pc.tool->risk(pc.args);
            pc.summary = pc.tool->summarize(pc.args);
            pc.canParallel = pc.tool->supportsParallel(pc.args);

            const bool requiresGate = (pc.risk == Risk::High) || (!cfg.autoApprove && pc.risk != Risk::Low);
            if (requiresGate)
            {
                const std::string cacheKey = detail::approvalCacheKey(*pc.tool, pc.args);
                if (session.approvedTools.contains(cacheKey))
                {
                    pc.accepted = true;
                }
                else
                {
                    ApprovalDecision decision = ApprovalDecision::AllowOnce;
                    if (approveFn)
                    {
                        ApprovalRequest req;
                        req.id = pc.call.id;
                        req.tool = pc.call.name;
                        req.summary = pc.summary;
                        req.args = pc.call.arguments;
                        req.risk = pc.risk;
                        decision = approveFn(req);
                    }
                    else if (!cfg.autoApprove)
                    {
                        decision = ApprovalDecision::Deny;
                    }

                    AgentEvent ae;
                    ae.kind = EventKind::Approval;
                    ae.id = pc.call.id;
                    ae.name = pc.call.name;
                    ae.args = pc.summary;
                    ae.risk = pc.risk;
                    ae.ok = (decision != ApprovalDecision::Deny);
                    if (emit)
                    {
                        emit(ae);
                    }

                    if (decision == ApprovalDecision::Deny)
                    {
                        pc.denied = true;
                        pc.ok = false;
                        pc.output = "error: tool call denied by approval policy";
                        continue;
                    }
                    if (decision == ApprovalDecision::AllowSession)
                    {
                        session.approvedTools.insert(cacheKey);
                    }
                }
            }
            pc.accepted = true;
        }

        auto runSingle = [&](size_t idx)
        {
            auto &pc = prepared[idx];
            if (!pc.accepted)
            {
                return;
            }
            if (stopToken.stop_requested())
            {
                pc.ok = false;
                pc.output = "error: tool execution cancelled";
                return;
            }
            ToolCtx workerCtx;
            workerCtx.root = ctx.root;
            workerCtx.toolSpilloverLimit = ctx.toolSpilloverLimit;
            workerCtx.stopToken = stopToken;
            workerCtx.loopHooks = ctx.loopHooks;
            workerCtx.toolOutbound = ctx.toolOutbound;
            // 非并发屏障直接共享 ctx（允许 TodoTool 更新 todos）
            ToolCtx &targetCtx = pc.canParallel ? workerCtx : ctx;

            const auto t0 = std::chrono::steady_clock::now();
            auto res = pc.tool->run(pc.args, targetCtx);
            const auto t1 = std::chrono::steady_clock::now();
            pc.durationMs = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count());
            if (res)
            {
                pc.ok = true;
                pc.output = std::move(*res);
            }
            else
            {
                pc.ok = false;
                pc.output = "error: " + res.error();
            }
        };

        if (emit)
        {
            for (const auto &pc : prepared)
            {
                if (pc.accepted)
                {
                    AgentEvent ev;
                    ev.kind = EventKind::ToolStart;
                    ev.id = pc.call.id;
                    ev.name = pc.call.name;
                    ev.args = pc.call.arguments;
                    ev.risk = pc.risk;
                    emit(ev);
                }
            }
        }

        // 将连续的 canParallel 段作为批并发派发，写操作/非并发工具作为独占屏障运行
        size_t pos = 0;
        while (pos < prepared.size())
        {
            if (stopToken.stop_requested())
            {
                outcome.cancelled = true;
                for (size_t k = pos; k < prepared.size(); ++k)
                {
                    if (prepared[k].accepted && prepared[k].output.empty())
                    {
                        prepared[k].ok = false;
                        prepared[k].output = "error: tool execution cancelled";
                    }
                }
                break;
            }

            if (prepared[pos].accepted && prepared[pos].canParallel)
            {
                size_t end = pos + 1;
                while (end < prepared.size() && prepared[end].accepted && prepared[end].canParallel)
                {
                    ++end;
                }
                const size_t batchLen = end - pos;
                if (batchLen > 1)
                {
                    const size_t maxThreads = std::max<size_t>(1, cfg.maxParallelToolCalls);
                    const size_t nWorkers = std::min(batchLen, maxThreads);
                    std::atomic<size_t> cursor{pos};
                    {
                        std::vector<std::jthread> workers;
                        workers.reserve(nWorkers);
                        for (size_t w = 0; w < nWorkers; ++w)
                        {
                            workers.emplace_back([&]() {
                                while (true)
                                {
                                    const size_t idx = cursor.fetch_add(1, std::memory_order_relaxed);
                                    if (idx >= end)
                                    {
                                        break;
                                    }
                                    runSingle(idx);
                                }
                            });
                        }
                    }
                }
                else
                {
                    runSingle(pos);
                }
                pos = end;
            }
            else
            {
                runSingle(pos);
                ++pos;
            }
        }

        outcome.toolMessages.reserve(prepared.size());
        for (auto &pc : prepared)
        {
            if (pc.accepted)
            {
                ++outcome.executedCount;
            }
            if (emit)
            {
                AgentEvent ev;
                ev.kind = EventKind::ToolResult;
                ev.id = pc.call.id;
                ev.name = pc.call.name;
                ev.output = pc.output;
                ev.ok = pc.ok;
                ev.duration_ms = pc.durationMs;
                ev.risk = pc.risk;
                emit(ev);
            }
            outcome.toolMessages.push_back(
                Message::toolResult(std::move(pc.call.id), std::move(pc.call.name), std::move(pc.output)));
        }
        return outcome;
    }

} // namespace mynet::agent
