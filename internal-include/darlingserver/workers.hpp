/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef _DARLINGSERVER_WORKERS_HPP_
#define _DARLINGSERVER_WORKERS_HPP_

#include <queue>
#include <functional>
#include <thread>
#include <vector>
#include <mutex>
#include <condition_variable>
#include <unordered_map>
#include <chrono>
#include <optional>

#include <darlingserver/config.hpp>

namespace DarlingServer {
	template<class WorkItem>
	class WorkQueue {
	private:
		std::mutex _queueMutex;
		std::queue<WorkItem> _workItems;
		std::function<void(WorkItem)> _workerFunction;
		std::unordered_map<std::thread::id, std::thread> _workerThreads;
		size_t _threadsAvailable = 0;
		std::condition_variable _cv;
		bool _dying = false;
		bool _inlineActive = false;
		bool _unlimitedThreads = false;

		static constexpr unsigned int minimumThreads() {
			return (Config::singleThreadedWorkQueue) ? 1 : 2;
		};

		static unsigned int maximumThreads() {
			if (!Config::singleThreadedWorkQueue) {
				unsigned int hw = std::thread::hardware_concurrency();
				if (hw > 0 && hw > minimumThreads()) {
					// we used to take the main thread into account by doing `hw - 1`,
					// but we no longer do that because the main thread is going to be sleeping most of the time.
					// therefore, it makes sense to create as many worker threads as there are CPUs/cores.
					return hw;
				}
			}

			return minimumThreads();
		};

		static constexpr std::chrono::seconds temporaryWorkerWaitPeriod() {
			return std::chrono::seconds(15);
		};

		void worker(bool permanent) {
			std::optional<WorkItem> workItem = std::nullopt;
			std::unique_lock lock(_queueMutex, std::defer_lock);

			while (true) {
				// acquire the lock for the condition variable
				lock.lock();

				// we're going to wait for work, so we're available
				++_threadsAvailable;

				bool waitResult;
				auto predicate = [&, this]() {
					// if we're dying, stop waiting
					if (_dying) {
						--_threadsAvailable;
						return true;
					}

					// if we have a work item ready, take it and stop waiting
					// (unless the work is currently being run inline; items queued meanwhile wait for it to finish)
					if (!_inlineActive && _workItems.size() > 0) {
						workItem = std::move(_workItems.front());
						_workItems.pop();
						--_threadsAvailable;
						return true;
					}

					// otherwise, let's keep waiting
					return false;
				};

				if (permanent) {
					// permanent workers just wait until there's work available (or the queue is being destroyed)
					_cv.wait(lock, predicate);
					waitResult = true;
				} else {
					// temporary workers wait for a certain period of time for work; if there's no work available after that period, they die
					waitResult = _cv.wait_for(lock, temporaryWorkerWaitPeriod(), predicate);
				}

				// if the queue is being destroyed, let the thread die
				if (_dying) {
					return;
				}

				// if we failed to find any work items, let's die
				if (!waitResult) {
					auto thisThread = std::move(_workerThreads[std::this_thread::get_id()]);
					_workerThreads.erase(thisThread.get_id());
					thisThread.detach();
					return;
				}

				// drop the lock to perform the work
				lock.unlock();

				// perform the work
				_workerFunction(std::move(workItem.value()));
				workItem = std::nullopt;
			}
		};

	public:
		/**
		 * With `unlimitedThreads`, a temporary worker is started whenever no worker is free, however many there are
		 * already. This is for work that can wait for a long time (such as reading a file served by a guest process),
		 * where a limit would leave new work waiting behind work that is stuck.
		 */
		WorkQueue(std::function<void(WorkItem)> workerFunction, bool unlimitedThreads = false):
			_workerFunction(workerFunction),
			_unlimitedThreads(unlimitedThreads)
		{
			std::scoped_lock lock(_queueMutex);

			// start the permanent worker threads
			for (size_t i = 0; i < minimumThreads(); ++i) {
				std::thread worker = std::thread(&WorkQueue::worker, this, true);
				_workerThreads[worker.get_id()] = std::move(worker);
			}
		};
		~WorkQueue() {
			// tell all the threads that we're being destroyed
			std::unique_lock lock(_queueMutex);
			_dying = true;
			lock.unlock();
			_cv.notify_all();

			// now wait for all of the threads to die
			for (auto& [id, thread]: _workerThreads) {
				thread.join();
			}
		};

		WorkQueue(const WorkQueue&) = delete;
		WorkQueue& operator=(const WorkQueue&) = delete;
		WorkQueue(WorkQueue&&) = delete;
		WorkQueue& operator=(WorkQueue&&) = delete;

		/**
		 * Runs the work item on the calling thread if a worker is idle and nothing is queued.
		 *
		 * Only available for the single-threaded work queue. While the item runs, workers don't take
		 * new items, so items are still processed one at a time, in order.
		 *
		 * @returns `true` if the item was run; `false` if the caller still has to push it.
		 */
		bool tryRunInline(WorkItem& workItem) {
			if (!Config::singleThreadedWorkQueue) {
				return false;
			}

			{
				std::scoped_lock lock(_queueMutex);
				if (_dying || _inlineActive || !_workItems.empty() || _threadsAvailable < minimumThreads()) {
					return false;
				}
				_inlineActive = true;
			}

			_workerFunction(std::move(workItem));

			// items queued while we ran (e.g. a thread woken by this call) are run here too,
			// which spares a cross-thread wakeup on the way to the reply
			std::unique_lock lock(_queueMutex);
			while (!_workItems.empty() && !_dying) {
				WorkItem next = std::move(_workItems.front());
				_workItems.pop();
				lock.unlock();
				_workerFunction(std::move(next));
				lock.lock();
			}
			_inlineActive = false;
			bool pending = !_workItems.empty();
			lock.unlock();

			if (pending) {
				_cv.notify_one();
			}

			return true;
		};

		void push(WorkItem workItem) {
			std::unique_lock lock(_queueMutex);
			_workItems.push(std::move(workItem));

			// an inline run hands the queue back to the workers when it finishes
			if (_inlineActive) {
				return;
			}

			// if there are no threads available to perform the work AND we have less than the
			// maximum number of worker threads currently active, spawn a temporary worker thread.
			if (_threadsAvailable == 0 && (_unlimitedThreads || _workerThreads.size() < maximumThreads())) {
				std::thread worker = std::thread(&WorkQueue::worker, this, false);
				_workerThreads[worker.get_id()] = std::move(worker);

				// note that we don't need to notify anyone in this case, since we want the new worker thread
				// to take care of the new work item (it's not a problem if another thread gets to it first, though).
			} else {
				// otherwise, notify one of the available threads that there's work available
				lock.unlock();
				_cv.notify_one();
			}
		};
	};
};

#endif // _DARLINGSERVER_WORKERS_HPP_
