#ifndef _SAFE_STACK_HPP_
#define _SAFE_STACK_HPP_

#include <deque>
#include <mutex>
#include <condition_variable>

template <typename T>
class SafeStack {
private:
    using size_type = typename std::deque<T>::size_type;

    std::deque<T> stack;
    size_type max_size;

    mutable std::mutex mutex;
    std::condition_variable cond_var_push;
    std::condition_variable cond_var_pop;

public:
    explicit SafeStack(size_type size): max_size(size) { }

    SafeStack(const SafeStack&) = delete;
    SafeStack& operator= (const SafeStack&) = delete;

    template<typename ...Args>
    void emplace(Args&&... args) {
        T instance(std::forward<Args>(args)...);

        std::unique_lock<std::mutex> lock(mutex);
        cond_var_push.wait(lock, [this]{ return stack.size() < max_size; });

        stack.emplace_back(std::move(instance));

        lock.unlock();
        cond_var_pop.notify_one();
    }

    T pop() {
        std::unique_lock<std::mutex> lock(mutex);
        cond_var_pop.wait(lock, [this]{ return !stack.empty(); });

        T ret(std::move(stack.back()));
        stack.pop_back();

        lock.unlock();
        cond_var_push.notify_one();

        return ret;
    }

    bool empty() const {
        std::lock_guard<std::mutex> lock(mutex);
        return stack.empty();
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex);
        stack.clear();
        cond_var_push.notify_all();
    }
};

#endif
