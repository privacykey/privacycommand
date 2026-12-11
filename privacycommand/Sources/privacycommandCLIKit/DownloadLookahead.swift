import Foundation

/// Prepare the next download while its predecessor is being inspected.
/// The caller consumes every result in input order, including preparation failures.
public enum DownloadLookahead {
    public static func run<Job: Sendable, Prepared: Sendable>(
        _ jobs: [Job],
        firstPending: Task<Prepared, Never>? = nil,
        prepare: @escaping @Sendable (Job) -> Prepared,
        consume: (Job, Prepared) async -> Void
    ) async {
        guard let first = jobs.first else { return }
        func start(_ job: Job) -> Task<Prepared, Never> {
            Task.detached { prepare(job) }
        }

        var pending = firstPending ?? start(first)
        for (index, job) in jobs.enumerated() {
            let prepared = await pending.value
            if index + 1 < jobs.count { pending = start(jobs[index + 1]) }
            await consume(job, prepared)
        }
    }
}
