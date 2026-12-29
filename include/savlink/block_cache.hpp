#pragma once

#include <algorithm>
#include <cstdint>
#include <future>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace savlink::cache {

struct BlockKey {
    std::string file;
    std::uint64_t index{};
    bool operator==(const BlockKey& other) const noexcept {
        return index == other.index && file == other.file;
    }
};

struct BlockKeyHash {
    std::size_t operator()(const BlockKey& key) const noexcept {
        const auto a = std::hash<std::string>{}(key.file);
        const auto b = std::hash<std::uint64_t>{}(key.index);
        return a ^ (b + 0x9e3779b9U + (a << 6) + (a >> 2));
    }
};

class BoundedBlockCache {
public:
    using Block = std::shared_ptr<std::vector<std::uint8_t>>;
    using ReadBlock = std::function<Block(const std::string&, std::uint64_t, std::size_t)>;

    enum class Mode { light, gaming };

    BoundedBlockCache() = default;
    ~BoundedBlockCache() {
        std::vector<std::future<void>> tasks;
        {
            std::lock_guard lock(mutex_);
            tasks.swap(prefetch_tasks_);
        }
        for (auto& task : tasks) task.wait();
    }

    void set_mode(Mode mode) {
        std::lock_guard lock(mutex_);
        mode_ = mode;
        // Gaming reads use the largest safe single-frame transfer supported by v1.
        // Normal mode keeps its existing 512 KiB block size.
        block_size_ = mode == Mode::gaming ? 4U * 1024U * 1024U : 512U * 1024U;
        max_bytes_ = mode == Mode::gaming ? 512ULL * 1024U * 1024U : 64ULL * 1024U * 1024U;
        clear_locked();
    }

    Mode mode() const noexcept { return mode_; }
    std::size_t block_size() const noexcept { return block_size_; }
    std::size_t max_bytes() const noexcept { return max_bytes_; }

    Block get(const std::string& file, std::uint64_t offset, const ReadBlock& reader) {
        BlockKey key{file, offset / block_size_};
        std::shared_future<Block> wait_for;
        std::promise<Block> promise;
        bool fetch = false;
        {
            std::lock_guard lock(mutex_);
            auto hit = blocks_.find(key);
            if (hit != blocks_.end()) {
                lru_.splice(lru_.begin(), lru_, hit->second);
                return hit->second->second;
            }
            auto flight = inflight_.find(key);
            if (flight != inflight_.end()) {
                wait_for = flight->second;
            } else {
                wait_for = promise.get_future().share();
                inflight_.emplace(key, wait_for);
                fetch = true;
            }
        }
        if (!fetch) return wait_for.get();

        Block result;
        try {
            result = reader(file, key.index * block_size_, block_size_);
            {
                std::lock_guard lock(mutex_);
                inflight_.erase(key);
                if (result) insert_locked(key, result);
            }
            promise.set_value(result);
        } catch (...) {
            {
                std::lock_guard lock(mutex_);
                inflight_.erase(key);
            }
            promise.set_exception(std::current_exception());
            throw;
        }
        return result;
    }

    void prefetch(const std::string& file, std::uint64_t offset, ReadBlock reader) {
        {
            std::lock_guard lock(mutex_);
            const BlockKey key{file, offset / block_size_};
            if (blocks_.find(key) != blocks_.end() || inflight_.find(key) != inflight_.end()) return;
            prefetch_tasks_.push_back(std::async(std::launch::async,
                [this, file, offset, reader = std::move(reader)]() mutable {
                    try { (void)get(file, offset, reader); } catch (...) {}
                }));
        }
    }

    void invalidate(const std::string& file) {
        std::lock_guard lock(mutex_);
        for (auto it = lru_.begin(); it != lru_.end();) {
            if (it->first.file == file) {
                current_bytes_ -= it->second->size();
                blocks_.erase(it->first);
                it = lru_.erase(it);
            } else {
                ++it;
            }
        }
    }

    void clear() {
        std::lock_guard lock(mutex_);
        clear_locked();
    }

private:
    using Entry = std::pair<BlockKey, Block>;
    using Iterator = std::list<Entry>::iterator;

    mutable std::mutex mutex_;
    std::size_t block_size_{512U * 1024U};
    std::size_t max_bytes_{64ULL * 1024U * 1024U};
    std::size_t current_bytes_{};
    Mode mode_{Mode::light};
    std::list<Entry> lru_;
    std::unordered_map<BlockKey, Iterator, BlockKeyHash> blocks_;
    std::unordered_map<BlockKey, std::shared_future<Block>, BlockKeyHash> inflight_;
    std::vector<std::future<void>> prefetch_tasks_;

    void clear_locked() {
        lru_.clear();
        blocks_.clear();
        current_bytes_ = 0;
    }

    void insert_locked(const BlockKey& key, const Block& data) {
        if (!data || data->empty()) return;
        while (current_bytes_ + data->size() > max_bytes_ && !lru_.empty()) {
            const auto& old = lru_.back();
            current_bytes_ -= old.second->size();
            blocks_.erase(old.first);
            lru_.pop_back();
        }
        if (data->size() > max_bytes_) return;
        lru_.emplace_front(key, data);
        blocks_[key] = lru_.begin();
        current_bytes_ += data->size();
    }
};

} // namespace savlink::cache
