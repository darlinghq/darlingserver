/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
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

#ifndef _DARLINGSERVER_TRANSLATION_JOB_HPP_
#define _DARLINGSERVER_TRANSLATION_JOB_HPP_

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <sys/types.h>
#include <vector>

namespace DarlingServer {
	/**
	 * Has the parts of a dyld shared cache that arm64 programs use translated ahead of time.
	 *
	 * The programs record what they needed (`<name>.used` in a private directory of their user). When the records have
	 * not changed for a while, or have kept changing for a longer while, this starts `darling-aot --update`, which decides
	 * what there is to do. Records that grow fast do not wait: when many programs start for the first time, each would keep
	 * translations of its own, and those that start later can share them already. Nothing waits for the result: without it,
	 * the programs translate for themselves, as before.
	 *
	 * The translator is a process of its own with the lowest priority, limited in time and memory. It ends with the
	 * server.
	 */
	class TranslationJob {
	public:
		struct Settings {
			std::string translator; // darling-aot
			std::string directory;  // of the records
			std::string powerSupplies = "/sys/class/power_supply";
			std::chrono::milliseconds interval = std::chrono::seconds(5);  // between two looks at the records
			std::chrono::milliseconds quiet = std::chrono::minutes(2);     // without a new record before a start
			// Long-running programs keep finding something new: after this time a start does not wait for them any more.
			// It is also the shortest time between two starts while they do.
			std::chrono::milliseconds patience = std::chrono::minutes(10);
			// Records that still change are translated once one has this many bytes, and again whenever one has grown by half
			uint64_t earlySize = 100000;
			std::chrono::milliseconds timeLimit = std::chrono::minutes(15);
			std::chrono::milliseconds watchInterval = std::chrono::seconds(1);
			// Resident without files, in bytes. The space for translations of shared caches is limited; a file that fills it
			// takes about 800 MiB.
			uint64_t memoryLimit = 3ull << 29;
			// Not started with less than this available on top of what it will take, and stopped when half of it is left
			uint64_t spareMemory = 1ull << 30;
			std::string memoryInformation = "/proc/meminfo";
			// A container or a service can have a limit of its own, below what the system has.
			std::string controlGroups = "/sys/fs/cgroup";
			std::string controlGroup = "/proc/self/cgroup";
			std::function<bool()> turnedOff = [] { return false; };
		};

		enum class Result {
			Nothing,   // no record, or none that has grown enough since the last start
			TooEarly,  // records still change
			TurnedOff, // also: stopped because it was turned off
			OnBattery,
			LittleMemory, // also: stopped because others need the memory
			Finished,
			Failed,
			TooSlow,   // stopped at the time limit
			TooBig,    // stopped at the memory limit
		};

	private:
		Settings _settings;
		std::map<std::string, uint64_t> _started; // the sizes of the records at the last start
		std::optional<std::chrono::steady_clock::time_point> _waiting; // since when there is something to do but records change

		std::optional<std::chrono::steady_clock::time_point> _retry; // not before this, after it was stopped for others

		pid_t _spawn() const;
		uint64_t _availableMemory() const;

	public:
		explicit TranslationJob(Settings settings);

		/** Looks at the records once and does the work, if there is any. */
		Result check();

		/** The settings for a prefix: the user's records there, and the translator installed with this server. */
		static Settings settingsFor(const std::string& prefix, const std::string& libexecPath, uid_t uid);

		/**
		 * Starts a thread that checks from time to time, for as long as the server runs. Does nothing if the translations
		 * or the records are turned off (`DARLING_ARM64_AOT=0`, `DARLING_ARM64_PERSISTENT_CACHE=0`) or there is no translator.
		 */
		static void start(Settings settings);

		static bool onBattery(const std::string& powerSupplies);

		/** The memory the system can give to programs without swapping, in bytes; 0 if it cannot be told. */
		static uint64_t availableMemory(const std::string& memoryInformation);

		/**
		 * What is left below the lowest memory limit of a control group (version 2) and the groups around it, in bytes;
		 * nothing if there is no limit.
		 */
		static std::optional<uint64_t> availableGroupMemory(const std::string& controlGroups, const std::string& controlGroup);

		/** About what the translator takes at its peak for a record of this size, in bytes. */
		static uint64_t expectedMemory(uint64_t recordSize);
	};
};

#endif // _DARLINGSERVER_TRANSLATION_JOB_HPP_
