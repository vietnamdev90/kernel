/*
 *  Burst-Oriented Response Enhancer (BORE) CPU Scheduler
 *  Copyright (C) 2021-2025 Masahito Suzuki <firelzrd@gmail.com>
 */
#include <linux/cpuset.h>
#include <linux/idr.h>
#include <linux/pid_namespace.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/sched/task.h>
#include <linux/sched/bore.h>
#include <linux/version.h>
#include "sched.h"

#ifdef CONFIG_SCHED_BORE
DEFINE_STATIC_KEY_TRUE(sched_bore_key);
u8   __read_mostly sched_bore                   = 1;
u8   __read_mostly sched_burst_inherit_type     = 2;
u8   __read_mostly sched_burst_protect_slice_lv = 1;
u8   __read_mostly sched_burst_smoothness       = 1;
u8   __read_mostly sched_burst_penalty_offset   = 24;
uint __read_mostly sched_burst_penalty_scale    = 1536;
uint __read_mostly sched_burst_cache_lifetime   = 75000000;

uint __read_mostly sched_credit_cap_us = 16000;

static int __maybe_unused maxval_6_bits  =   63;
static int __maybe_unused maxval_8_bits  =  255;
static int __maybe_unused maxval_12_bits = 4095;
static int __maybe_unused maxval_16_bits = 65535;
static int __maybe_unused maxval_1_million = 1000000;

#define MAX_BURST_PENALTY ((40U << 8) - 1)
#define BURST_CACHE_SAMPLE_LIMIT 63
#define BURST_CACHE_SCAN_LIMIT (BURST_CACHE_SAMPLE_LIMIT * 2)
#define BURST_CACHE_THREAD_LIMIT 126

static u32 bore_reciprocal_lut[BURST_CACHE_SAMPLE_LIMIT + 1];
static struct bore_ctx init_bore_ctx;

#ifdef CONFIG_64BIT
#define BORE_PRIO_EXT 7
#else
#define BORE_PRIO_EXT 0
#endif
#define BORE_MAX_PRIO (NICE_WIDTH - 1 + BORE_PRIO_EXT)

static const u32 bore_ext_weight_fp[] = {
	12288, 9830, 7864, 6291, 5033, 4027, 3221,
};

static const u32 bore_ext_wmult[] = {
	357913941, 447410632, 559263290, 699101337,
	873841945, 1092139685, 1365428908,
};

static inline u32 prio_weight_fp(int prio) {
	if (prio < NICE_WIDTH)
		return (u32)sched_prio_to_weight[prio] << 10;
	return bore_ext_weight_fp[prio - NICE_WIDTH];
}

static inline u32 prio_wmult(int prio) {
	if (prio < NICE_WIDTH)
		return sched_prio_to_wmult[prio];
	return bore_ext_wmult[prio - NICE_WIDTH];
}

void bore_load_weight(int prio, struct load_weight *lw) {
	lw->weight     = prio_weight_fp(prio) >> (20 - NICE_0_LOAD_SHIFT);
	lw->inv_weight = prio_wmult(prio);
}

DEFINE_STATIC_KEY_TRUE(sched_burst_inherit_key);
DEFINE_STATIC_KEY_TRUE(sched_burst_ancestor_key);
DEFINE_STATIC_KEY_TRUE (sched_burst_protect_slice_cond_key);
DEFINE_STATIC_KEY_FALSE(sched_burst_protect_slice_prefer_key);
DEFINE_STATIC_KEY_FALSE(sched_credit_key);

static inline u32 log2p1_u64_u32fp(u64 v, u8 fp) {
	if (unlikely(!v)) return 0;
	int clz = __builtin_clzll(v);
	int exponent = 64 - clz;
	u32 mantissa = (u32)((v << clz) << 1 >> (64 - fp));
	return exponent << fp | mantissa;
}

static inline u32 calc_burst_penalty(u64 burst_time) {
	u32 greed = log2p1_u64_u32fp(burst_time, 8),
		tolerance = sched_burst_penalty_offset << 8;
	s32 diff = (s32)(greed - tolerance);
	u32 penalty = diff & ~(diff >> 31);
	u32 scaled_penalty = penalty * sched_burst_penalty_scale >> 10;
	s32 overflow = scaled_penalty - MAX_BURST_PENALTY;
	return scaled_penalty - (overflow & ~(overflow >> 31));
}

static inline u64 rescale_slice(u64 delta, u8 old_prio, u8 new_prio) {
	u64 unscaled, rescaled;
	unscaled = mul_u64_u32_shr(delta   , prio_weight_fp(old_prio), 20);
	rescaled = mul_u64_u32_shr(unscaled, prio_wmult    (new_prio), 22);
	return rescaled;
}

static inline u32 binary_smooth(u32 new, u32 old) {
	u32 is_growing = (new > old);
	u32 increment = (new - old) * is_growing;
	u32 shift = sched_burst_smoothness;
	u32 smoothed = old + ((increment + (1U << shift) - 1) >> shift);
	return (new & ~(-is_growing)) | (smoothed & (-is_growing));
}

static void reweight_task_by_prio(struct task_struct *p, int prio) {
	if (task_has_idle_policy(p)) return;

	struct sched_entity *se = &p->se;
	struct load_weight lw;
	bore_load_weight(prio, &lw);

	if (se->on_rq) {
		p->bore->stop_update = true;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
		/*
		 * reweight_task_fair() commits the current task's runtime via
		 * update_curr_fair() first; stop_update keeps that from
		 * re-entering the burst accounting we are in the middle of.
		 */
		reweight_task_fair(task_rq(p), p, &lw);
#else
		reweight_entity(cfs_rq_of(se), se, lw.weight);
		se->load.inv_weight = lw.inv_weight;
#endif
		p->bore->stop_update = false;
	} else {
		se->load.weight = lw.weight;
		se->load.inv_weight = lw.inv_weight;
	}
}

u8 bore_prio(struct task_struct *p) {
	int prio = p->static_prio - MAX_RT_PRIO;
	if (static_branch_likely(&sched_bore_key))
		prio += bore_score(p);
	prio &= ~(prio >> 31);
	s32 diff = prio - BORE_MAX_PRIO;
	prio -= (diff & ~(diff >> 31));
	return (u8)prio;
}

static void update_penalty(struct task_struct *p) {
	struct bore_ctx *ctx = p->bore;

	u8  prev_prio = bore_prio(p);

	s32 diff = (s32)ctx->curr_penalty - (s32)ctx->prev_penalty;
	u16 max_val = ctx->curr_penalty - (diff & (diff >> 31));
	u32 is_kthread = !!(p->flags & PF_KTHREAD);
	ctx->penalty = max_val & -(s32)(!is_kthread);

	u8 new_prio = bore_prio(p);
	if (new_prio != prev_prio)
		reweight_task_by_prio(p, new_prio);
}

void bore_run(struct task_struct *p, u64 delta_exec) {
	struct bore_ctx *ctx = p->bore;
	if (unlikely(!ctx)) return;
	if (ctx->stop_update) return;

	ctx->burst_time += delta_exec;
	u32 curr_penalty = ctx->curr_penalty = calc_burst_penalty(ctx->burst_time);

	if (curr_penalty <= ctx->prev_penalty) return;
	update_penalty(p);
}

static void restart_burst(struct task_struct *p) {
	struct bore_ctx *ctx = p->bore;
	u32 new_penalty;
	if (unlikely(!ctx)) return;
	new_penalty = binary_smooth(ctx->curr_penalty, ctx->prev_penalty);
	ctx->prev_penalty = new_penalty;
	ctx->curr_penalty = 0;
	ctx->burst_time = 0;
	update_penalty(p);
}

static inline bool stop_is_voluntary(struct task_struct *p) {
	const unsigned int forced = TASK_UNINTERRUPTIBLE | TASK_RTLOCK_WAIT |
		__TASK_STOPPED | __TASK_TRACED | TASK_FROZEN;

	return p->in_iowait ||
		!((READ_ONCE(p->__state) & forced) || cgroup_task_frozen(p));
}

#ifdef DEQUEUE_THROTTLE
#define BORE_DEQUEUE_AWAKE	(DEQUEUE_DELAYED | DEQUEUE_THROTTLE)
#else
#define BORE_DEQUEUE_AWAKE	DEQUEUE_DELAYED
#endif

void bore_sleep(struct task_struct *p, int flags, u64 now) {
	if (!(flags & DEQUEUE_SLEEP) ||
	    (flags & BORE_DEQUEUE_AWAKE)) return;
	if (unlikely(!p->bore)) return;
	p->bore->sleep_start = now;
	if (stop_is_voluntary(p))
		restart_burst(p);
}

void bore_wake(struct task_struct *p) {
	struct sched_entity *se = &p->se;
	s64 slept;
	u64 credit;

	if (unlikely(!p->bore)) return;
	slept = rq_clock(task_rq(p)) - p->bore->sleep_start;
	if (!p->bore->sleep_start || slept <= 0) return;
	p->bore->sleep_start = 0;
	credit = min_t(u64, slept, (u64)sched_credit_cap_us * NSEC_PER_USEC);

	if (credit && se->deadline > credit)
		se->deadline -= credit;
}

void bore_yield(struct task_struct *p) {
	struct sched_entity *se = &p->se;
	s64 vscaled, vremain = se->deadline - se->vruntime;

	u8 old_prio = bore_prio(p);
	restart_burst(p);
	u8 new_prio = bore_prio(p);

	if (old_prio > new_prio) {
		vscaled = rescale_slice(abs(vremain), old_prio, new_prio);
		if (unlikely(vremain < 0))
			vscaled = -vscaled;
		se->deadline = se->vruntime + vscaled;
	}
}

static inline bool task_is_bore_eligible(struct task_struct *p)
{return p && p->bore && p->sched_class == &fair_sched_class && !p->exit_state;}

#ifndef for_each_child_task
#define for_each_child_task(p, t) \
	list_for_each_entry_rcu(t, &(p)->children, sibling)
#endif

static bool has_more_children(struct task_struct *p, u32 limit)
{
	struct task_struct *thread = p, *child;
	u32 count = 0, thread_count = 0;

	do {
		for_each_child_task(thread, child) {
			if (rcu_access_pointer(child->real_parent) != thread) break;
			if (++count > limit) return true;
		}
		thread = next_thread(thread);
	} while (thread != p && ++thread_count < BURST_CACHE_THREAD_LIMIT);

	return false;
}

static inline bool burst_cache_expired(struct bore_bc *bc, u64 now) {
	struct bore_bc bc_val = { .value = READ_ONCE(bc->value) };
	u64 timestamp = (u64)bc_val.timestamp << BORE_BC_TIMESTAMP_SHIFT;
	return now - timestamp > (u64)sched_burst_cache_lifetime;
}

static void update_burst_cache(struct bore_bc *bc,
		struct task_struct *p, u32 count, u32 total, u64 now) {
	u32 average = (count == 1) ? total :
		(u32)(((u64)total * bore_reciprocal_lut[count]) >> 32);

	struct bore_bc new_bc = {
		.penalty = max(average, p->bore->penalty),
		.timestamp = now >> BORE_BC_TIMESTAMP_SHIFT
	};
	WRITE_ONCE(bc->value, new_bc.value);
}

static void update_subtree_cache(struct task_struct *p, bool use_leaves, u64 now) {
	struct task_struct *leader = p->group_leader, *thread = p, *child;
	u32 count = 0, total = 0, scan_count = 0, thread_count = 0;

	do {
		for_each_child_task(thread, child) {
			if (rcu_access_pointer(child->real_parent) != thread) break;
			if (count >= BURST_CACHE_SAMPLE_LIMIT) goto done;
			if (scan_count++ >= BURST_CACHE_SCAN_LIMIT) goto done;

			struct task_struct *sample = child;
			if (use_leaves)
				for (struct task_struct *next;
						(next = list_first_or_null_rcu(&sample->children,
							struct task_struct, sibling));
						sample = next) {}

			if (!task_is_bore_eligible(sample)) continue;
			count++;
			total += sample->bore->penalty;
		}
		thread = next_thread(thread);
	} while (thread != p && ++thread_count < BURST_CACHE_THREAD_LIMIT);
done:
	update_burst_cache(&leader->bore->subtree, leader, count, total, now);
}

static u32 inherit_from_parent(struct task_struct *parent,
									u64 clone_flags, u64 now) {
	struct bore_bc bc_val;

	if (clone_flags & CLONE_PARENT)
		parent = rcu_dereference(parent->real_parent);

	struct bore_bc *bc = &parent->group_leader->bore->subtree;

	if (burst_cache_expired(bc, now))
		update_subtree_cache(parent, false, now);

	bc_val.value = READ_ONCE(bc->value);
	return (u32)bc_val.penalty;
}

static u32 inherit_from_ancestor_hub(struct task_struct *parent,
										u64 clone_flags, u64 now) {
	struct bore_bc bc_val;
	struct task_struct *ancestor = parent;
	u32 known_children = 0;

	if (clone_flags & CLONE_PARENT) {
		ancestor = rcu_dereference(ancestor->real_parent);
		known_children = 1;
	}

	for (struct task_struct *next;
			(next = rcu_dereference(ancestor->real_parent)) != ancestor &&
			burst_cache_expired(&ancestor->group_leader->bore->subtree, now) &&
			!has_more_children(ancestor, known_children);
			ancestor = next, known_children = 1) {}

	struct bore_bc *bc = &ancestor->group_leader->bore->subtree;

	if (burst_cache_expired(bc, now))
		update_subtree_cache(ancestor, true, now);

	bc_val.value = READ_ONCE(bc->value);
	return (u32)bc_val.penalty;
}

static u32 inherit_from_thread_group(struct task_struct *p, u64 now) {
	struct bore_bc bc_val;
	struct task_struct *leader = p->group_leader;
	struct bore_bc *bc = &leader->bore->group;

	if (burst_cache_expired(bc, now)) {
		struct task_struct *sibling;
		u32 count = 0, total = 0, scan_count = 0;

		for_each_thread(leader, sibling) {
			if (count >= BURST_CACHE_SAMPLE_LIMIT) break;
			if (scan_count++ >= BURST_CACHE_SCAN_LIMIT) break;

			if (!task_is_bore_eligible(sibling)) continue;
			count++;
			total += sibling->bore->penalty;
		}

		update_burst_cache(bc, leader, count, total, now);
	}

	bc_val.value = READ_ONCE(bc->value);
	return (u32)bc_val.penalty;
}

static u32 inherited_penalty(struct task_struct *parent, u64 clone_flags, u64 now) {
	if (clone_flags & CLONE_THREAD)
		return inherit_from_thread_group(parent, now);
	if (!static_branch_likely(&sched_burst_inherit_key))
		return 0;
	if (static_branch_likely(&sched_burst_ancestor_key))
		return inherit_from_ancestor_hub(parent, clone_flags, now);
	return inherit_from_parent(parent, clone_flags, now);
}

void bore_fork(struct task_struct *p,
	       struct task_struct *parent, u64 clone_flags, u64 now) {
	if (!static_branch_likely(&sched_bore_key) || !task_is_bore_eligible(p)) return;
	if (unlikely(!p->bore || !parent->bore)) return;

	struct bore_ctx *ctx = p->bore;
	rcu_read_lock();
	ctx->prev_penalty  = max_t(u32, ctx->prev_penalty,
		inherited_penalty(parent, clone_flags, now));
	ctx->curr_penalty  = 0;
	ctx->burst_time    = 0;
	ctx->sleep_start   = 0;
	ctx->stop_update   = false;
	ctx->futex_waiting = false;
	ctx->subtree.value = 0;
	ctx->group.value   = 0;
	update_penalty(p);
	rcu_read_unlock();
}

void bore_switched_to_fair(struct task_struct *p) {
	set_load_weight(p, true);
}

static void update_inherit_type(void) {
	switch(sched_burst_inherit_type) {
	case 1:
		static_branch_enable(&sched_burst_inherit_key);
		static_branch_disable(&sched_burst_ancestor_key);
		break;
	case 2:
		static_branch_enable(&sched_burst_inherit_key);
		static_branch_enable(&sched_burst_ancestor_key);
		break;
	default:
		static_branch_disable(&sched_burst_inherit_key);
		break;
	}
}

void __init bore_init(void) {
	printk(KERN_INFO "%s %s by %s\n",
		SCHED_BORE_PROGNAME, SCHED_BORE_VERSION, SCHED_BORE_AUTHOR);

	bore_reciprocal_lut[0] = 0;
	for (int i = 1; i <= BURST_CACHE_SAMPLE_LIMIT; i++)
		bore_reciprocal_lut[i] = (u32)div64_u64(0xffffffffULL + i, i);

	/* init_task has static lifetime and must always anchor inheritance. */
	init_task.bore = &init_bore_ctx;
	update_inherit_type();

	if (sched_credit_cap_us)
		static_branch_enable(&sched_credit_key);
}

static void readjust_all_task_weights(void) {
	struct task_struct *process, *task;
	struct rq *rq;
	struct rq_flags rf;

	scoped_guard(write_lock_irq, &tasklist_lock)
	for_each_process_thread(process, task) {
		if (!task_is_bore_eligible(task)) continue;
		rq = task_rq_lock(task, &rf);
		update_rq_clock(rq);
		reweight_task_by_prio(task, bore_prio(task));
		task_rq_unlock(rq, task, &rf);
	}
}

static int sched_bore_update_handler(const struct ctl_table *table,
		int write, void __user *buffer, size_t *lenp, loff_t *ppos) {
	int ret = proc_dou8vec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;

	if (sched_bore)
		static_branch_enable(&sched_bore_key);
	else
		static_branch_disable(&sched_bore_key);

	readjust_all_task_weights();

	return 0;
}

static int sched_burst_inherit_type_update_handler(const struct ctl_table *table,
		int write, void __user *buffer, size_t *lenp, loff_t *ppos) {
	int ret = proc_dou8vec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;

	update_inherit_type();

	return 0;
}

static int sched_burst_protect_slice_lv_update_handler(const struct ctl_table *table,
		int write, void __user *buffer, size_t *lenp, loff_t *ppos) {
	int ret = proc_dou8vec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;

	if (sched_burst_protect_slice_lv == 1 ||
	    sched_burst_protect_slice_lv == 2)
		static_branch_enable(&sched_burst_protect_slice_cond_key);
	else
		static_branch_disable(&sched_burst_protect_slice_cond_key);

	if (sched_burst_protect_slice_lv >= 2)
		static_branch_enable(&sched_burst_protect_slice_prefer_key);
	else
		static_branch_disable(&sched_burst_protect_slice_prefer_key);

	return 0;
}

static int sched_credit_cap_us_update_handler(const struct ctl_table *table,
		int write, void __user *buffer, size_t *lenp, loff_t *ppos) {
	int ret = proc_douintvec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;

	if (sched_credit_cap_us)
		static_branch_enable(&sched_credit_key);
	else
		static_branch_disable(&sched_credit_key);

	return 0;
}

#ifdef CONFIG_SYSCTL
static struct ctl_table sched_bore_sysctls[] = {
	{
		.procname	= "sched_bore",
		.data		= &sched_bore,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = sched_bore_update_handler,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_ONE,
	},
	{
		.procname	= "sched_burst_inherit_type",
		.data		= &sched_burst_inherit_type,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = sched_burst_inherit_type_update_handler,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_TWO,
	},
	{
		.procname	= "sched_burst_smoothness",
		.data		= &sched_burst_smoothness,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = proc_dou8vec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_THREE,
	},
	{
		.procname	= "sched_burst_penalty_offset",
		.data		= &sched_burst_penalty_offset,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = proc_dou8vec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= &maxval_6_bits,
	},
	{
		.procname	= "sched_burst_penalty_scale",
		.data		= &sched_burst_penalty_scale,
		.maxlen		= sizeof(uint),
		.mode		= 0644,
		.proc_handler = proc_douintvec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= &maxval_12_bits,
	},
	{
		.procname	= "sched_burst_cache_lifetime",
		.data		= &sched_burst_cache_lifetime,
		.maxlen		= sizeof(uint),
		.mode		= 0644,
		.proc_handler = proc_douintvec,
	},
	{
		.procname	= "sched_burst_protect_slice_lv",
		.data		= &sched_burst_protect_slice_lv,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = sched_burst_protect_slice_lv_update_handler,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_THREE,
	},
	{
		.procname	= "sched_credit_cap_us",
		.data		= &sched_credit_cap_us,
		.maxlen		= sizeof(uint),
		.mode		= 0644,
		.proc_handler = sched_credit_cap_us_update_handler,
		.extra1		= SYSCTL_ZERO,
		.extra2		= &maxval_1_million,
	},
};

static int __init sched_bore_sysctl_init(void) {
	register_sysctl_init("kernel", sched_bore_sysctls);
	return 0;
}
late_initcall(sched_bore_sysctl_init);

#endif // CONFIG_SYSCTL

#endif /* CONFIG_SCHED_BORE */
