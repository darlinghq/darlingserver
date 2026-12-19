#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape/hooks.internal.h>
#include <darlingserver/duct-tape/thread.h>
#include <darlingserver/duct-tape/log.h>

#include <kern/locks.h>
#include <kern/waitq.h>
#include <kern/thread.h>

#include <stdlib.h>

//
// mutex
//
// we can't use a waitq for this because waitqs themselves need to use locks.
//

// now you might be asking yourself:
// "why in the world would you have a queue for microthreads to wait if you already have a lock for the queue?"
// the reason is that that lock is a Linux futex-based lock. it will put the entire thread to sleep.
// however, we only want to suspend the microthread so that the thread itself is free to work with other microthreads
// while that microthread is waiting for the lock.
//
// therefore, we use the "actual" lock to control access to the queue and have a very brief critical section for the "actual" thread.
//
// as mentioned earlier, we want to be able to process other microthreads on "actual" threads while the current microthread
// waits for a lock. however, if that wasn't the case, we could use an "actual" lock if we knew for certain that none of the XNU code
// sleeps while holding a lock. however, that's simply not the case, and having to check for each possible case where locks are used in the relevant
// code would not be worth the effort. as for why sleeping a microthread while holding the lock would be undesirable in the case of an "actual" lock,
// it would mean that a deadlock could occur if the microthread holding the lock were "switched" out and all the microthreads that run after it want
// to acquire that lock (and then the microthread holding the lock would never get a chance to run and unlock it).
//
// also note that we need to hold the actual lock until the microthread is fully suspended.
// that's why the thread_suspend hook has an optional `libsimple_lock_t*` parameter.
// the hook is supposed to unlock the lock passed in for that argument once the microthread is fully suspended.
// this way, we can be certain that we won't miss any wakeups (from someone trying to resume us just after we add ourselves to the queue but before we suspend).

void dtape_mutex_init(dtape_mutex_t* mutex) {
	mutex->dtape_owner = 0;
	libsimple_lock_init(&mutex->dtape_queue_lock);
	TAILQ_INIT(&mutex->dtape_queue_head);
};

void dtape_mutex_assert(dtape_mutex_t* mutex, bool should_be_owned) {
	bool owned = mutex->dtape_owner == (uintptr_t)current_thread();

	if (should_be_owned && !owned) {
		panic("Lock assertion failed (not owned but expected to be owned)");
	} else if (!should_be_owned && owned) {
		panic("Lock assertion failed (owned but expected not to be owned)");
	}
};

void dtape_mutex_lock(dtape_mutex_t* mutex) {
	thread_t xthread = current_thread();
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);

	if (!thread) {
		// this is the intended path for code that runs outside a microthread. the server's main loop does this on each
		// reply to a server-to-client call (it signals the semaphore the waiting microthread sleeps on, which takes the
		// semaphore's spin lock, i.e. its waitq's lock, and then the lock of the thread it wakes; spin locks are mutexes here)
		// and when it checks a Mach port kqchan.
		// a run of a large application does that millions of times, so this is not reported above debug level.
		dtape_log_debug("Trying to lock mutex without an active thread!");
		// if we don't have an active thread, we fall back to using the queue lock (which is a native lock).
		// note that this means that any microthreads that want to lock the lock will sleep for real!
		// therefore, callers that try to do this must only lock the lock for short periods
		while (true) {
			// FIXME: we really should be using a condvar here; right now, we're just spinning until the owner drops the lock.
			//        we'd need to implement condvars in libsimple first, though.
			libsimple_lock_lock(&mutex->dtape_queue_lock);
			if (mutex->dtape_owner == 0) {
				return;
			}
			libsimple_lock_unlock(&mutex->dtape_queue_lock);
#if __x86_64__ || __i386__
			__builtin_ia32_pause();
#elif __aarch64__
			__asm__ volatile("yield");
#endif
		}
	}

	dtape_mutex_assert(mutex, false);

	libsimple_lock_lock(&mutex->dtape_queue_lock);

	while (true) {
		if (mutex->dtape_owner == 0 || mutex->dtape_owner == (uintptr_t)xthread) {
			// lock successfully acquired
			mutex->dtape_owner = (uintptr_t)xthread;
			libsimple_lock_unlock(&mutex->dtape_queue_lock);
			__atomic_thread_fence(__ATOMIC_ACQUIRE);
			return;
		}

		// lock not acquired; let's wait
		TAILQ_INSERT_TAIL(&mutex->dtape_queue_head, &thread->mutex_link, link);

		// this call drops the lock
		dtape_hooks->thread_suspend(thread->context, NULL, NULL, &mutex->dtape_queue_lock);

		// dtape_mutex_unlock() takes the thread it wakes off the queue, but a thread can also resume here without
		// having been woken, as in dtape_condvar_wait(). leave the queue in that case, too; inserting the link again
		// while it is still queued would corrupt the queue.
		libsimple_lock_lock(&mutex->dtape_queue_lock);
		dtape_mutex_link_t* link;
		TAILQ_FOREACH(link, &mutex->dtape_queue_head, link) {
			if (link == &thread->mutex_link) {
				TAILQ_REMOVE(&mutex->dtape_queue_head, link, link);
				break;
			}
		}
	}
};

bool dtape_mutex_try_lock(dtape_mutex_t* mutex) {
	thread_t xthread = current_thread();
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);

	if (!thread) {
		dtape_log_debug("Trying to lock mutex without an active thread!");
		// see lck_mtx_lock()
		if (libsimple_lock_try_lock(&mutex->dtape_queue_lock)) {
			if (mutex->dtape_owner == 0) {
				return TRUE;
			}
			libsimple_lock_unlock(&mutex->dtape_queue_lock);
		}
		return FALSE;
	}

	dtape_mutex_assert(mutex, false);

	// the owner may only be examined with the queue lock held: a holder without an active thread
	// (see lck_mtx_lock()) owns the mutex by holding the queue lock, while the owner field stays 0
	if (!libsimple_lock_try_lock(&mutex->dtape_queue_lock)) {
		return FALSE;
	}

	if (mutex->dtape_owner == 0 || mutex->dtape_owner == (uintptr_t)xthread) {
		// lock successfully acquired
		mutex->dtape_owner = (uintptr_t)xthread;
		libsimple_lock_unlock(&mutex->dtape_queue_lock);
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		return TRUE;
	}

	// lock not acquired
	libsimple_lock_unlock(&mutex->dtape_queue_lock);
	return FALSE;
};

void dtape_mutex_unlock(dtape_mutex_t* mutex) {
	thread_t xcurr_thread = current_thread();
	dtape_thread_t* curr_thread = dtape_thread_for_xnu_thread(xcurr_thread);

	if (!curr_thread) {
		dtape_log_debug("Trying to unlock mutex without an active thread!");
		// see lck_mtx_lock()
		return libsimple_lock_unlock(&mutex->dtape_queue_lock);
	}

	dtape_mutex_assert(mutex, true);

	libsimple_lock_lock(&mutex->dtape_queue_lock);
	mutex->dtape_owner = 0;

	dtape_mutex_link_t* link = TAILQ_FIRST(&mutex->dtape_queue_head);

	if (!link) {
		// uncontended case
		// no one is waiting for the lock, so we don't need to wake anyone up.
		goto out;
	}

	// contended case
	// one or more microthreads are waiting; wake the oldest waiter (the one at the head of queue).
	TAILQ_REMOVE(&mutex->dtape_queue_head, link, link);
	dtape_thread_t* thread = __container_of(link, dtape_thread_t, mutex_link);
	dtape_hooks->thread_resume(thread->context);

out:
	libsimple_lock_unlock(&mutex->dtape_queue_lock);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	return;
};

// darlingserver keeps no lock statistics, so a lock group only records its name
lck_grp_t* lck_grp_alloc_init(const char* grp_name, lck_grp_attr_t* attr) {
	lck_grp_t* grp = calloc(1, sizeof(*grp));
	if (grp) {
		strlcpy(grp->lck_grp_name, grp_name, sizeof(grp->lck_grp_name));
	}
	return grp;
};

void lck_grp_free(lck_grp_t* grp) {
	free(grp);
};

void lck_mtx_init(lck_mtx_t* lock, lck_grp_t* grp, lck_attr_t* attr) {
	dtape_mutex_init(&lock->dtape_mutex);
};

void lck_mtx_destroy(lck_mtx_t* lock, lck_grp_t* grp) {
	if (lock->dtape_mutex.dtape_owner != 0) {
		panic("Attempt to destroy lock while being held");
	}
};

void lck_mtx_assert(lck_mtx_t* lock, unsigned int type) {
	dtape_mutex_assert(&lock->dtape_mutex, type == LCK_ASSERT_OWNED);
};

void lck_mtx_lock(lck_mtx_t* lock) {
	dtape_mutex_lock(&lock->dtape_mutex);
};

boolean_t lck_mtx_try_lock(lck_mtx_t* lock) {
	return dtape_mutex_try_lock(&lock->dtape_mutex);
};

void lck_mtx_lock_spin_always(lck_mtx_t* lock) {
	lck_mtx_lock(lock);
};

void lck_mtx_lock_spin(lck_mtx_t* lock) {
	lck_mtx_lock(lock);
};

void lck_mtx_unlock(lck_mtx_t* lock) {
	dtape_mutex_unlock(&lock->dtape_mutex);
};

void lck_mtx_init_ext(lck_mtx_t* lck, struct _lck_mtx_ext_* lck_ext, lck_grp_t* grp, lck_attr_t* attr) {
	lck_mtx_init(lck, grp, attr);
};

lck_mtx_t* lck_mtx_alloc_init(lck_grp_t* grp, lck_attr_t* attr) {
	lck_mtx_t* lck = kalloc(sizeof(lck_mtx_t));
	if (!lck) {
		return NULL;
	}
	lck_mtx_init(lck, grp, attr);
	return lck;
}

void lck_mtx_free(lck_mtx_t* lck, lck_grp_t* grp) {
	lck_mtx_destroy(lck, grp);
	kfree(lck, sizeof(lck_mtx_t));
};

//
// spin lock
//
// because duct-taped code runs in actual Linux threads and
// we can't disable preemption for real (not that we would want to),
// spin locks are just mutexes.
//

void lck_spin_init(lck_spin_t* lock, lck_grp_t* grp, lck_attr_t* attr) {
	lck_mtx_init(&lock->dtape_interlock, grp, attr);
};

void lck_spin_assert(lck_spin_t* lock, unsigned int type) {
	lck_mtx_assert(&lock->dtape_interlock, type);
};

void lck_spin_destroy(lck_spin_t* lock, lck_grp_t* grp) {
	lck_mtx_destroy(&lock->dtape_interlock, grp);
};

void lck_spin_lock(lck_spin_t* lock) {
	lck_mtx_lock(&lock->dtape_interlock);
};

boolean_t lck_spin_try_lock(lck_spin_t* lock) {
	return lck_mtx_try_lock(&lock->dtape_interlock);
};

void lck_spin_unlock(lck_spin_t* lock) {
	lck_mtx_unlock(&lock->dtape_interlock);
};

void lck_spin_lock_grp(lck_spin_t* lock, lck_grp_t* grp) {
	lck_spin_lock(lock);
};

boolean_t lck_spin_try_lock_grp(lck_spin_t* lock, lck_grp_t* grp) {
	return lck_spin_try_lock(lock);
};

//
// waitq lock
//

void waitq_lock_init(struct waitq* wq) {
	usimple_lock_init(&wq->dtape_waitq_interlock, 0);
};

void waitq_lock(struct waitq *wq) {
	usimple_lock(&wq->dtape_waitq_interlock, LCK_GRP_NULL);
};

void waitq_unlock(struct waitq *wq) {
	usimple_unlock(&wq->dtape_waitq_interlock);
};

unsigned int waitq_lock_try(struct waitq* wq) {
	return usimple_lock_try(&wq->dtape_waitq_interlock, LCK_GRP_NULL);
};

//
// usimple lock

void (usimple_lock)(usimple_lock_t lock) {
	lck_spin_lock(&lock->dtape_interlock);
};

void usimple_lock_init(usimple_lock_t lock, unsigned short tag) {
	lck_spin_init(&lock->dtape_interlock, LCK_GRP_NULL, LCK_ATTR_NULL);
};

void usimple_unlock(usimple_lock_t lock) {
	lck_spin_unlock(&lock->dtape_interlock);
};

unsigned int usimple_lock_try(usimple_lock_t lock, lck_grp_t* grp) {
	return lck_spin_try_lock(&lock->dtape_interlock);
};

//
// ticket lock
//

void lck_ticket_init(lck_ticket_t* tlock, lck_grp_t* grp) {
	lck_spin_init(&tlock->dtape_lock, LCK_GRP_NULL, LCK_ATTR_NULL);
};

void (lck_ticket_lock)(lck_ticket_t* tlock) {
	lck_spin_lock(&tlock->dtape_lock);
};

void lck_ticket_unlock(lck_ticket_t* tlock) {
	lck_spin_unlock(&tlock->dtape_lock);
};

void lck_ticket_assert_owned(lck_ticket_t* tlock) {
	lck_spin_assert(&tlock->dtape_lock, LCK_ASSERT_OWNED);
};

//
// read-write lock
//

// read-write lock
//

// the lock state lives in the `data` word of lck_rw_t, using the same layout as XNU's i386 lck_rw_t
// (reader count, interlock bit, writer-wanted bit and the "someone is waiting" bits).
// a zero-filled lck_rw_t is an unlocked lock, so statically declared locks need no initialization.
//
// the interlock is only ever held for a few instructions and never across a sleep, so spinning on it is fine.
// all sleeping is done with assert_wait()/thread_block(), which only suspends the microthread.

// the lck_rw_t of each architecture has a 32-bit state word and room for two more words, whose
// addresses serve as the events readers and writers sleep on.
#if __x86_64__ || __i386__
	#define DTAPE_RW_DATA(lock) (&(lock)->data)
	#define DTAPE_RW_READER_EVENT(lock) ((event_t)&(lock)->lck_rw_tag)
	#define DTAPE_RW_WRITER_EVENT(lock) ((event_t)&(lock)->lck_rw_pad8)
#elif __aarch64__
	#define DTAPE_RW_DATA(lock) (&(lock)->word.data)
	#define DTAPE_RW_READER_EVENT(lock) ((event_t)&(lock)->word.lck_rw_pad4)
	#define DTAPE_RW_WRITER_EVENT(lock) ((event_t)&(lock)->lck_rw_owner)
#else
	#error lck_rw_t layout not known for this architecture
#endif

static inline void dtape_cpu_relax(void) {
#if __x86_64__ || __i386__
	__builtin_ia32_pause();
#elif __aarch64__
	__asm__ volatile("yield");
#endif
};

static uint32_t dtape_rw_interlock_acquire(lck_rw_t* lock) {
	while (true) {
		uint32_t data = __atomic_load_n(DTAPE_RW_DATA(lock), __ATOMIC_RELAXED);
		if (!(data & LCK_RW_INTERLOCK) && __atomic_compare_exchange_n(DTAPE_RW_DATA(lock), &data, data | LCK_RW_INTERLOCK, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
			return data | LCK_RW_INTERLOCK;
		}
		dtape_cpu_relax();
	}
};

static void dtape_rw_interlock_release(lck_rw_t* lock, uint32_t data) {
	__atomic_store_n(DTAPE_RW_DATA(lock), data & ~LCK_RW_INTERLOCK, __ATOMIC_RELEASE);
};

void lck_rw_init(lck_rw_t* lock, lck_grp_t* grp, lck_attr_t* attr) {
	__atomic_store_n(DTAPE_RW_DATA(lock), 0, __ATOMIC_RELAXED);
#if __x86_64__ || __i386__
	lock->lck_rw_pad4 = 0;
	lock->lck_rw_pad8 = 0;
	lock->lck_rw_pad12 = 0;
#else
	lock->word.lck_rw_pad4 = 0;
	lock->lck_rw_owner = NULL;
#endif
};

lck_rw_t* lck_rw_alloc_init(lck_grp_t* grp, lck_attr_t* attr) {
	lck_rw_t* lock = kalloc(sizeof(lck_rw_t));
	if (!lock) {
		return NULL;
	}
	lck_rw_init(lock, grp, attr);
	return lock;
};

void lck_rw_destroy(lck_rw_t* lock, lck_grp_t* grp) {
	if (__atomic_load_n(DTAPE_RW_DATA(lock), __ATOMIC_RELAXED) & (LCK_RW_SHARED_MASK | LCK_RW_WANT_EXCL | LCK_RW_WANT_UPGRADE)) {
		panic("Attempt to destroy read-write lock while being held");
	}
};

void lck_rw_free(lck_rw_t* lock, lck_grp_t* grp) {
	lck_rw_destroy(lock, grp);
	kfree(lock, sizeof(lck_rw_t));
};

void lck_rw_lock_shared(lck_rw_t* lock) {
	while (true) {
		uint32_t data = dtape_rw_interlock_acquire(lock);

		if (!(data & (LCK_RW_WANT_EXCL | LCK_RW_WANT_UPGRADE))) {
			dtape_rw_interlock_release(lock, data + LCK_RW_SHARED_READER);
			return;
		}

		// a writer holds or is waiting for the lock; wait for it to finish
		assert_wait(DTAPE_RW_READER_EVENT(lock), THREAD_UNINT);
		dtape_rw_interlock_release(lock, data | LCK_RW_R_WAITING);
		thread_block(THREAD_CONTINUE_NULL);
	}
};

void lck_rw_lock_exclusive(lck_rw_t* lock) {
	uint32_t data;

	// first become the (only) pending writer
	while (true) {
		data = dtape_rw_interlock_acquire(lock);

		if (!(data & (LCK_RW_WANT_EXCL | LCK_RW_WANT_UPGRADE))) {
			data |= LCK_RW_WANT_EXCL;
			break;
		}

		assert_wait(DTAPE_RW_WRITER_EVENT(lock), THREAD_UNINT);
		dtape_rw_interlock_release(lock, data | LCK_RW_W_WAITING);
		thread_block(THREAD_CONTINUE_NULL);
	}

	// then wait for the readers that got in earlier to drain
	while (data & LCK_RW_SHARED_MASK) {
		assert_wait(DTAPE_RW_WRITER_EVENT(lock), THREAD_UNINT);
		dtape_rw_interlock_release(lock, data | LCK_RW_W_WAITING);
		thread_block(THREAD_CONTINUE_NULL);
		data = dtape_rw_interlock_acquire(lock);
	}

	dtape_rw_interlock_release(lock, data);
};

lck_rw_type_t lck_rw_done(lck_rw_t* lock) {
	uint32_t data = dtape_rw_interlock_acquire(lock);
	lck_rw_type_t type;
	bool wake_readers = false;
	bool wake_writers = false;

	if (data & LCK_RW_SHARED_MASK) {
		type = LCK_RW_TYPE_SHARED;
		data -= LCK_RW_SHARED_READER;

		// the last reader out lets a pending writer proceed
		if (!(data & LCK_RW_SHARED_MASK) && (data & LCK_RW_W_WAITING)) {
			data &= ~LCK_RW_W_WAITING;
			wake_writers = true;
		}
	} else {
		type = LCK_RW_TYPE_EXCLUSIVE;
		data &= ~(LCK_RW_WANT_EXCL | LCK_RW_WANT_UPGRADE);

		if (data & LCK_RW_W_WAITING) {
			data &= ~LCK_RW_W_WAITING;
			wake_writers = true;
		}
		if (data & LCK_RW_R_WAITING) {
			data &= ~LCK_RW_R_WAITING;
			wake_readers = true;
		}
	}

	dtape_rw_interlock_release(lock, data);

	if (wake_writers) {
		thread_wakeup(DTAPE_RW_WRITER_EVENT(lock));
	}
	if (wake_readers) {
		thread_wakeup(DTAPE_RW_READER_EVENT(lock));
	}

	return type;
};

void lck_rw_unlock_shared(lck_rw_t* lock) {
	if (lck_rw_done(lock) != LCK_RW_TYPE_SHARED) {
		panic("Read-write lock unlocked as shared, but was not held shared");
	}
};

void lck_rw_unlock_exclusive(lck_rw_t* lock) {
	if (lck_rw_done(lock) != LCK_RW_TYPE_EXCLUSIVE) {
		panic("Read-write lock unlocked as exclusive, but was not held exclusive");
	}
};

void lck_rw_lock(lck_rw_t* lock, lck_rw_type_t type) {
	if (type == LCK_RW_TYPE_SHARED) {
		lck_rw_lock_shared(lock);
	} else if (type == LCK_RW_TYPE_EXCLUSIVE) {
		lck_rw_lock_exclusive(lock);
	} else {
		panic("Invalid read-write lock type %u", type);
	}
};

void lck_rw_unlock(lck_rw_t* lock, lck_rw_type_t type) {
	if (type == LCK_RW_TYPE_SHARED) {
		lck_rw_unlock_shared(lock);
	} else if (type == LCK_RW_TYPE_EXCLUSIVE) {
		lck_rw_unlock_exclusive(lock);
	} else {
		panic("Invalid read-write lock type %u", type);
	}
};

wait_result_t lck_rw_sleep(lck_rw_t* lock, lck_sleep_action_t lck_sleep_action, event_t event, wait_interrupt_t interruptible) {
	wait_result_t res;
	lck_rw_type_t held_type;

	if ((lck_sleep_action & ~LCK_SLEEP_MASK) != 0) {
		panic("Invalid lock sleep action %x\n", lck_sleep_action);
	}

	res = assert_wait(event, interruptible);
	if (res == THREAD_WAITING) {
		held_type = lck_rw_done(lock);
		res = thread_block(THREAD_CONTINUE_NULL);

		if (!(lck_sleep_action & LCK_SLEEP_UNLOCK)) {
			if (lck_sleep_action & LCK_SLEEP_SHARED) {
				lck_rw_lock_shared(lock);
			} else if (lck_sleep_action & LCK_SLEEP_EXCLUSIVE) {
				lck_rw_lock_exclusive(lock);
			} else {
				lck_rw_lock(lock, held_type);
			}
		}
	} else if (lck_sleep_action & LCK_SLEEP_UNLOCK) {
		lck_rw_done(lock);
	}

	return res;
};

void lck_rw_assert(lck_rw_t* lock, unsigned int type) {
	uint32_t data = __atomic_load_n(DTAPE_RW_DATA(lock), __ATOMIC_RELAXED);
	bool shared = (data & LCK_RW_SHARED_MASK) != 0;
	bool exclusive = !shared && (data & (LCK_RW_WANT_EXCL | LCK_RW_WANT_UPGRADE)) != 0;

	switch (type) {
		case LCK_RW_ASSERT_SHARED:
			if (shared) {
				return;
			}
			break;
		case LCK_RW_ASSERT_EXCLUSIVE:
			if (exclusive) {
				return;
			}
			break;
		case LCK_RW_ASSERT_HELD:
			if (shared || exclusive) {
				return;
			}
			break;
		case LCK_RW_ASSERT_NOTHELD:
			if (!shared && !exclusive) {
				return;
			}
			break;
		default:
			break;
	}

	panic("Read-write lock assertion %u failed", type);
};

void lck_rw_clear_promotion(thread_t thread, uintptr_t trace_obj) {
	dtape_stub_safe();
};

uintptr_t unslide_for_kdebug(void* object) {
	dtape_stub_safe();
	return 0;
};

#define LOCK_SNOOP_SPINS 100

// <copied from="xnu://7195.141.2/osfmk/kern/locks.c">

/*
 * Routine:	lck_spin_sleep
 */
wait_result_t
lck_spin_sleep_grp(
	lck_spin_t              *lock,
	lck_sleep_action_t      lck_sleep_action,
	event_t                 event,
	wait_interrupt_t        interruptible,
	lck_grp_t               *grp)
{
	wait_result_t   res;

	if ((lck_sleep_action & ~LCK_SLEEP_MASK) != 0) {
		panic("Invalid lock sleep action %x\n", lck_sleep_action);
	}

	res = assert_wait(event, interruptible);
	if (res == THREAD_WAITING) {
		lck_spin_unlock(lock);
		res = thread_block(THREAD_CONTINUE_NULL);
		if (!(lck_sleep_action & LCK_SLEEP_UNLOCK)) {
			lck_spin_lock_grp(lock, grp);
		}
	} else if (lck_sleep_action & LCK_SLEEP_UNLOCK) {
		lck_spin_unlock(lock);
	}

	return res;
}

/*
 * Routine:	lck_mtx_sleep
 */
wait_result_t
lck_mtx_sleep(
	lck_mtx_t               *lck,
	lck_sleep_action_t      lck_sleep_action,
	event_t                 event,
	wait_interrupt_t        interruptible)
{
	wait_result_t   res;
	thread_t                thread = current_thread();

	KERNEL_DEBUG(MACHDBG_CODE(DBG_MACH_LOCKS, LCK_MTX_SLEEP_CODE) | DBG_FUNC_START,
	    VM_KERNEL_UNSLIDE_OR_PERM(lck), (int)lck_sleep_action, VM_KERNEL_UNSLIDE_OR_PERM(event), (int)interruptible, 0);

	if ((lck_sleep_action & ~LCK_SLEEP_MASK) != 0) {
		panic("Invalid lock sleep action %x\n", lck_sleep_action);
	}

	if (lck_sleep_action & LCK_SLEEP_PROMOTED_PRI) {
		/*
		 * We overload the RW lock promotion to give us a priority ceiling
		 * during the time that this thread is asleep, so that when it
		 * is re-awakened (and not yet contending on the mutex), it is
		 * runnable at a reasonably high priority.
		 */
		thread->rwlock_count++;
	}

	res = assert_wait(event, interruptible);
	if (res == THREAD_WAITING) {
		lck_mtx_unlock(lck);
		res = thread_block(THREAD_CONTINUE_NULL);
		if (!(lck_sleep_action & LCK_SLEEP_UNLOCK)) {
			if ((lck_sleep_action & LCK_SLEEP_SPIN)) {
				lck_mtx_lock_spin(lck);
			} else if ((lck_sleep_action & LCK_SLEEP_SPIN_ALWAYS)) {
				lck_mtx_lock_spin_always(lck);
			} else {
				lck_mtx_lock(lck);
			}
		}
	} else if (lck_sleep_action & LCK_SLEEP_UNLOCK) {
		lck_mtx_unlock(lck);
	}

	if (lck_sleep_action & LCK_SLEEP_PROMOTED_PRI) {
		if ((thread->rwlock_count-- == 1 /* field now 0 */) && (thread->sched_flags & TH_SFLAG_RW_PROMOTED)) {
			/* sched_flags checked without lock, but will be rechecked while clearing */
			lck_rw_clear_promotion(thread, unslide_for_kdebug(event));
		}
	}

	KERNEL_DEBUG(MACHDBG_CODE(DBG_MACH_LOCKS, LCK_MTX_SLEEP_CODE) | DBG_FUNC_END, (int)res, 0, 0, 0, 0);

	return res;
}

/*
 * Routine:	lck_mtx_sleep_deadline
 */
wait_result_t
lck_mtx_sleep_deadline(
	lck_mtx_t               *lck,
	lck_sleep_action_t      lck_sleep_action,
	event_t                 event,
	wait_interrupt_t        interruptible,
	uint64_t                deadline)
{
	wait_result_t   res;
	thread_t                thread = current_thread();

	KERNEL_DEBUG(MACHDBG_CODE(DBG_MACH_LOCKS, LCK_MTX_SLEEP_DEADLINE_CODE) | DBG_FUNC_START,
	    VM_KERNEL_UNSLIDE_OR_PERM(lck), (int)lck_sleep_action, VM_KERNEL_UNSLIDE_OR_PERM(event), (int)interruptible, 0);

	if ((lck_sleep_action & ~LCK_SLEEP_MASK) != 0) {
		panic("Invalid lock sleep action %x\n", lck_sleep_action);
	}

	if (lck_sleep_action & LCK_SLEEP_PROMOTED_PRI) {
		/*
		 * See lck_mtx_sleep().
		 */
		thread->rwlock_count++;
	}

	res = assert_wait_deadline(event, interruptible, deadline);
	if (res == THREAD_WAITING) {
		lck_mtx_unlock(lck);
		res = thread_block(THREAD_CONTINUE_NULL);
		if (!(lck_sleep_action & LCK_SLEEP_UNLOCK)) {
			if ((lck_sleep_action & LCK_SLEEP_SPIN)) {
				lck_mtx_lock_spin(lck);
			} else {
				lck_mtx_lock(lck);
			}
		}
	} else if (lck_sleep_action & LCK_SLEEP_UNLOCK) {
		lck_mtx_unlock(lck);
	}

	if (lck_sleep_action & LCK_SLEEP_PROMOTED_PRI) {
		if ((thread->rwlock_count-- == 1 /* field now 0 */) && (thread->sched_flags & TH_SFLAG_RW_PROMOTED)) {
			/* sched_flags checked without lock, but will be rechecked while clearing */
			lck_rw_clear_promotion(thread, unslide_for_kdebug(event));
		}
	}

	KERNEL_DEBUG(MACHDBG_CODE(DBG_MACH_LOCKS, LCK_MTX_SLEEP_DEADLINE_CODE) | DBG_FUNC_END, (int)res, 0, 0, 0, 0);

	return res;
}

/*
 * Routine:     mutex_pause
 *
 * Called by former callers of simple_lock_pause().
 */
#define MAX_COLLISION_COUNTS    32
#define MAX_COLLISION   8

unsigned int max_collision_count[MAX_COLLISION_COUNTS];

uint32_t collision_backoffs[MAX_COLLISION] = {
	10, 50, 100, 200, 400, 600, 800, 1000
};


void
mutex_pause(uint32_t collisions)
{
	wait_result_t wait_result;
	uint32_t        back_off;

	if (collisions >= MAX_COLLISION_COUNTS) {
		collisions = MAX_COLLISION_COUNTS - 1;
	}
	max_collision_count[collisions]++;

	if (collisions >= MAX_COLLISION) {
		collisions = MAX_COLLISION - 1;
	}
	back_off = collision_backoffs[collisions];

	wait_result = assert_wait_timeout((event_t)mutex_pause, THREAD_UNINT, back_off, NSEC_PER_USEC);
	assert(wait_result == THREAD_WAITING);

	wait_result = thread_block(THREAD_CONTINUE_NULL);
	assert(wait_result == THREAD_TIMED_OUT);
}

void *
hw_wait_while_equals(void **address, void *current)
{
	void *v;
	uint64_t end = 0;

	for (;;) {
		for (int i = 0; i < LOCK_SNOOP_SPINS; i++) {
#ifdef __DARLING__
#if __x86_64__ || __i386__
			__builtin_ia32_pause();
#elif __aarch64__
			__asm__ volatile("yield");
#else
			#warning Missing CPU pause for this architecture
#endif
#else
			cpu_pause();
#endif
#if OS_ATOMIC_HAS_LLSC
			v = os_atomic_load_exclusive(address, relaxed);
			if (__probable(v != current)) {
				os_atomic_clear_exclusive();
				return v;
			}
			wait_for_event();
#else
			v = os_atomic_load(address, relaxed);
			if (__probable(v != current)) {
				return v;
			}
#endif // OS_ATOMIC_HAS_LLSC
		}
#ifndef __DARLING__
		if (end == 0) {
			end = ml_get_timebase() + LOCK_PANIC_TIMEOUT;
		} else if (ml_get_timebase() >= end) {
			panic("Wait while equals timeout @ *%p == %p", address, v);
		}
#endif // __DARLING__
	}
}

// </copied>
