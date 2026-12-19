using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Threading;
using Pspkt.Certification.ProcessContainment;

namespace Pspkt.Certification.ProcessContainment.Qualification
{
    public static class ShippingRunDriver
    {
        private const int MaximumComponentMilliseconds = 20000;
        private const int MaximumWaitSegmentMilliseconds = 25;
        private const string IdentityReason = "ScriptPinMismatch";
        private const string GuardReason = "AlreadyInvoked";
        private static RetainedWorkerLease s_workerLease;

        public static string[] RunFixedShipping(string componentId, ContainedPowerShellRequest request, long componentDeadlineQpc)
        {
            string expectedAdmissionMessage;
            string expectedAdmissionReason;
            if (string.Equals(componentId, "Admission.ReparseReject", StringComparison.Ordinal))
            {
                expectedAdmissionMessage = "A reparse point is present in the path.";
                expectedAdmissionReason = "ReparseRejected";
            }
            else if (string.Equals(componentId, "Admission.ScriptPinMismatchReject", StringComparison.Ordinal))
            {
                expectedAdmissionMessage = "The retained file bytes differ from their admitted SHA-256.";
                expectedAdmissionReason = "ScriptPinMismatch";
            }
            else if (string.Equals(componentId, "Admission.ExecutableFileIdMismatchReject", StringComparison.Ordinal))
            {
                expectedAdmissionMessage = "A retained file changed its admitted file identity.";
                expectedAdmissionReason = "ExecutableIdentityMismatch";
            }
            else if (string.Equals(componentId, "Admission.SingleOwnerGuard", StringComparison.Ordinal))
            {
                expectedAdmissionMessage = "The retained file bytes differ from their admitted SHA-256.";
                expectedAdmissionReason = "ScriptPinMismatch";
            }
            else
            {
                throw new ArgumentException("The shipping component ID is not admitted.", "componentId");
            }

            if (request == null)
            {
                throw new ArgumentNullException("request");
            }
            long now = Stopwatch.GetTimestamp();
            long frequency = Stopwatch.Frequency;
            if (componentDeadlineQpc <= now || frequency <= 0 ||
                ((double)componentDeadlineQpc - now) * 1000 / frequency > MaximumComponentMilliseconds)
            {
                throw new ArgumentOutOfRangeException("componentDeadlineQpc", "The shared component deadline must be a live endpoint within twenty seconds.");
            }
            if (Interlocked.CompareExchange(ref s_workerLease, null, null) != null)
            {
                throw new InvalidOperationException("The dedicated host retains a failed shipping worker lease.");
            }

            List<string> evidence = new List<string>(4);
            if (!string.Equals(componentId, "Admission.SingleOwnerGuard", StringComparison.Ordinal))
            {
                try
                {
                    RequireRemainingTime(componentDeadlineQpc);
                    int managedThreadId = Thread.CurrentThread.ManagedThreadId;
                    long before = Stopwatch.GetTimestamp();
                    ContainedPowerShellResult result = ContainedPowerShellRunner.Run(request, CancellationToken.None);
                    long after = Stopwatch.GetTimestamp();
                    evidence.Add(FormatResult(componentId, 0, componentDeadlineQpc, managedThreadId, before, after, result));
                    RequireExpectedResult(result, expectedAdmissionMessage, expectedAdmissionReason, false, managedThreadId, before, after, componentDeadlineQpc);
                    return evidence.ToArray();
                }
                catch (Exception exception)
                {
                    throw Failure("The fixed shipping admission oracle failed.", evidence, exception);
                }
            }

            RetainedWorkerLease lease = new RetainedWorkerLease(request);
            if (Interlocked.CompareExchange(ref s_workerLease, lease, null) != null)
            {
                lease.Arrivals.Dispose();
                lease.Release.Dispose();
                throw new InvalidOperationException("The dedicated host already owns a shipping worker lease.");
            }
            ContainedPowerShellResult[] results = lease.Results;
            Exception[] workerFailures = lease.WorkerFailures;
            long[] beforeCalls = lease.BeforeCalls;
            long[] afterCalls = lease.AfterCalls;
            int[] managedThreadIds = lease.ManagedThreadIds;
            CountdownEvent arrivals = lease.Arrivals;
            ManualResetEventSlim release = lease.Release;
            Thread[] workers = lease.Workers;
            bool[] started = lease.Started;
            bool[] joined = lease.Joined;
            Exception coordinationFailure = null;
            try
            {
                for (int index = 0; index < workers.Length; index++)
                {
                    int resultIndex = index;
                    workers[index] = new Thread(delegate()
                    {
                        try
                        {
                            managedThreadIds[resultIndex] = Thread.CurrentThread.ManagedThreadId;
                            arrivals.Signal();
                            if (!WaitForRelease(release, componentDeadlineQpc))
                            {
                                throw new TimeoutException("The shared component deadline expired before worker release.");
                            }
                            RequireRemainingTime(componentDeadlineQpc);
                            beforeCalls[resultIndex] = Stopwatch.GetTimestamp();
                            try
                            {
                                results[resultIndex] = ContainedPowerShellRunner.Run(request, CancellationToken.None);
                            }
                            finally
                            {
                                afterCalls[resultIndex] = Stopwatch.GetTimestamp();
                            }
                        }
                        catch (Exception exception)
                        {
                            workerFailures[resultIndex] = exception;
                        }
                    });
                    workers[index].IsBackground = true;
                    RequireRemainingTime(componentDeadlineQpc);
                    workers[index].Start();
                    started[index] = true;
                }
                if (!WaitForArrivals(arrivals, componentDeadlineQpc))
                {
                    throw new TimeoutException("Both dedicated workers did not arrive before the shared component deadline.");
                }
                release.Set();
            }
            catch (Exception exception)
            {
                coordinationFailure = exception;
            }
            finally
            {
                try
                {
                    release.Set();
                }
                catch (Exception exception)
                {
                    if (coordinationFailure == null)
                    {
                        coordinationFailure = exception;
                    }
                }
                for (int index = 0; index < workers.Length; index++)
                {
                    if (started[index])
                    {
                        try
                        {
                            joined[index] = JoinBeforeDeadline(workers[index], componentDeadlineQpc);
                        }
                        catch (Exception exception)
                        {
                            if (coordinationFailure == null)
                            {
                                coordinationFailure = exception;
                            }
                        }
                    }
                }
            }

            for (int index = 0; index < results.Length; index++)
            {
                if (joined[index] && results[index] != null)
                {
                    evidence.Add(FormatResult(componentId, index, componentDeadlineQpc, managedThreadIds[index],
                        beforeCalls[index], afterCalls[index], results[index]));
                }
            }
            if (!joined[0] || !joined[1])
            {
                throw Failure("A dedicated worker did not join within the shared deadline; live worker custody is retained.", evidence, coordinationFailure);
            }
            if (coordinationFailure != null || workerFailures[0] != null || workerFailures[1] != null ||
                results[0] == null || results[1] == null)
            {
                throw Failure("The guard workers did not both return actual production results.", evidence,
                    coordinationFailure ?? workerFailures[0] ?? workerFailures[1]);
            }

            try
            {
                int identityIndex = string.Equals(results[0].PrimaryFailure == null ? null : results[0].PrimaryFailure.Reason,
                    IdentityReason, StringComparison.Ordinal) ? 0 : 1;
                int guardIndex = 1 - identityIndex;
                RequireExpectedResult(results[identityIndex], expectedAdmissionMessage, expectedAdmissionReason, false,
                    managedThreadIds[identityIndex], beforeCalls[identityIndex], afterCalls[identityIndex], componentDeadlineQpc);
                RequireExpectedResult(results[guardIndex], null, null, true, managedThreadIds[guardIndex],
                    beforeCalls[guardIndex], afterCalls[guardIndex], componentDeadlineQpc);
                if (managedThreadIds[0] == managedThreadIds[1] ||
                    results[0].NativeOwnerThreadId == results[1].NativeOwnerThreadId)
                {
                    throw new InvalidOperationException("The two calls did not use distinct dedicated managed and native threads.");
                }

                long overlapStart = Math.Max(results[0].RunStartQpc, results[1].RunStartQpc);
                long overlapEnd = Math.Min(results[0].RunEndQpc, results[1].RunEndQpc);
                evidence.Add("componentId=" + componentId + ";classification=" +
                    (overlapStart < overlapEnd ? "InvocationIntervalsOverlap" : "SequentialOnlyInconclusive") +
                    ";overlapStartQpc=" + Number(overlapStart) + ";overlapEndQpc=" + Number(overlapEnd) +
                    ";componentDeadlineQpc=" + Number(componentDeadlineQpc));
                if (overlapStart >= overlapEnd)
                {
                    throw new InvalidOperationException("The observed invocation intervals do not overlap; no concurrent-invocation credit is available.");
                }

                RequireRemainingTime(componentDeadlineQpc);
                int sequentialThreadId = Thread.CurrentThread.ManagedThreadId;
                long sequentialBefore = Stopwatch.GetTimestamp();
                ContainedPowerShellResult third = ContainedPowerShellRunner.Run(request, CancellationToken.None);
                long sequentialAfter = Stopwatch.GetTimestamp();
                evidence.Add(FormatResult(componentId, 2, componentDeadlineQpc, sequentialThreadId,
                    sequentialBefore, sequentialAfter, third));
                RequireExpectedResult(third, null, null, true, sequentialThreadId,
                    sequentialBefore, sequentialAfter, componentDeadlineQpc);
                arrivals.Dispose();
                release.Dispose();
                if (!object.ReferenceEquals(Interlocked.CompareExchange(ref s_workerLease, null, lease), lease))
                {
                    throw new InvalidOperationException("The dedicated host lost its shipping worker lease.");
                }
                return evidence.ToArray();
            }
            catch (Exception exception)
            {
                throw Failure("The fixed shipping guard oracle failed.", evidence, exception);
            }
        }

        private static string FormatResult(string componentId, int index, long deadline, int managedThreadId,
            long before, long after, ContainedPowerShellResult result)
        {
            ContainedPowerShellFailure primary = result.PrimaryFailure;
            return "componentId=" + componentId +
                ";resultIndex=" + Number(index) +
                ";outcome=" + result.Outcome +
                ";primaryReason=" + (primary == null ? "None" : primary.Reason) +
                ";primaryMessage=" + EncodeBounded(primary == null ? null : primary.Message) +
                ";createProcessCallCount=" + Number(result.CreateProcessCallCount) +
                ";resumeCalls=" + Number(result.ResumeCalls) +
                ";cleanupEpisodes=" + Number(result.CleanupEpisodes) +
                ";cleanupFailureCount=" + Number(result.CleanupFailures.Length) +
                ";resourcesRetired=" + result.ResourcesRetired +
                ";scratchRetired=" + result.ScratchRetired +
                ";scratchDirectory=" + EncodeBounded(result.ScratchDirectory) +
                ";rootExited=" + result.RootExited +
                ";rootProcessId=" + (result.RootProcessId.HasValue ? Number(result.RootProcessId.Value) : "None") +
                ";rootExitCode=" + (result.RootExitCode.HasValue ? Number(result.RootExitCode.Value) : "None") +
                ";driverManagedThreadId=" + Number(managedThreadId) +
                ";ownerManagedThreadId=" + Number(result.ManagedOwnerThreadId) +
                ";ownerNativeThreadId=" + Number(result.NativeOwnerThreadId) +
                ";beforeRunQpc=" + Number(before) +
                ";runStartQpc=" + Number(result.RunStartQpc) +
                ";runEndQpc=" + Number(result.RunEndQpc) +
                ";afterRunQpc=" + Number(after) +
                ";qpcFrequency=" + Number(result.QpcFrequency) +
                ";sourceIdentity=" + EncodeBounded(result.SourceIdentity) +
                ";componentDeadlineQpc=" + Number(deadline);
        }

        private static void RequireExpectedResult(ContainedPowerShellResult result, string admissionMessage, string admissionReason,
            bool alreadyInvoked, int managedThreadId, long before, long after, long deadline)
        {
            if (result == null || result.PrimaryFailure == null ||
                result.Outcome != ContainedPowerShellOutcome.RejectedBeforeCreate ||
                !string.Equals(result.PrimaryFailure.Reason, alreadyInvoked ? GuardReason : admissionReason, StringComparison.Ordinal) ||
                (!alreadyInvoked && !string.Equals(result.PrimaryFailure.Message, admissionMessage, StringComparison.Ordinal)) ||
                result.CreateProcessCallCount != 0 || result.ResumeCalls != 0 ||
                result.CleanupFailures.Length != 0 || !result.ResourcesRetired || !result.ScratchRetired ||
                result.RootProcessId.HasValue || result.RootExitCode.HasValue || result.RootExited ||
                result.ScratchDirectory != null ||
                result.ManagedOwnerThreadId != managedThreadId || result.NativeOwnerThreadId == 0 ||
                result.RunStartQpc < before || result.RunEndQpc < result.RunStartQpc ||
                result.RunEndQpc > after || after > deadline || result.QpcFrequency != Stopwatch.Frequency ||
                !string.Equals(result.SourceIdentity, typeof(ContainedPowerShellRunner).Assembly.FullName + "|" +
                    typeof(ContainedPowerShellRunner).Module.ModuleVersionId.ToString("D"), StringComparison.Ordinal) ||
                (alreadyInvoked ? result.CleanupEpisodes != 0 : result.CleanupEpisodes == 0))
            {
                throw new InvalidOperationException("The actual production result did not satisfy the fixed shipping oracle and complete retirement.");
            }
        }

        private static bool WaitForArrivals(CountdownEvent arrivals, long deadline)
        {
            int remaining;
            while ((remaining = RemainingMilliseconds(deadline)) > 0)
            {
                if (arrivals.Wait(Math.Min(remaining, MaximumWaitSegmentMilliseconds)))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool WaitForRelease(ManualResetEventSlim release, long deadline)
        {
            int remaining;
            while ((remaining = RemainingMilliseconds(deadline)) > 0)
            {
                if (release.Wait(Math.Min(remaining, MaximumWaitSegmentMilliseconds)))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool JoinBeforeDeadline(Thread worker, long deadline)
        {
            int remaining;
            while ((remaining = RemainingMilliseconds(deadline)) > 0)
            {
                if (worker.Join(Math.Min(remaining, MaximumWaitSegmentMilliseconds)))
                {
                    return true;
                }
            }
            return worker.Join(0);
        }

        private static int RemainingMilliseconds(long deadline)
        {
            double remainingTicks = (double)deadline - Stopwatch.GetTimestamp();
            if (remainingTicks <= 0)
            {
                return 0;
            }
            return (int)Math.Min(MaximumWaitSegmentMilliseconds,
                Math.Floor(remainingTicks * 1000 / Stopwatch.Frequency));
        }

        private static void RequireRemainingTime(long deadline)
        {
            if (RemainingMilliseconds(deadline) == 0)
            {
                throw new TimeoutException("The single component execution deadline has elapsed.");
            }
        }

        private static InvalidOperationException Failure(string reason, List<string> evidence, Exception cause)
        {
            StringBuilder description = new StringBuilder(reason);
            foreach (string record in evidence)
            {
                description.AppendLine().Append(record);
            }
            if (cause != null)
            {
                description.AppendLine().Append("failureType=").Append(cause.GetType().FullName);
            }
            return new InvalidOperationException(description.ToString(), cause);
        }

        private static string EncodeBounded(string value)
        {
            if (value == null)
            {
                return "None";
            }
            byte[] bytes = Encoding.UTF8.GetBytes(value);
            return bytes.Length > 512 ? "Overlong" : Convert.ToBase64String(bytes);
        }

        private static string Number(long value)
        {
            return value.ToString(CultureInfo.InvariantCulture);
        }

        private static string Number(uint value)
        {
            return value.ToString(CultureInfo.InvariantCulture);
        }

        private sealed class RetainedWorkerLease
        {
            internal readonly ContainedPowerShellRequest Request;
            internal readonly ContainedPowerShellResult[] Results;
            internal readonly Exception[] WorkerFailures;
            internal readonly long[] BeforeCalls;
            internal readonly long[] AfterCalls;
            internal readonly int[] ManagedThreadIds;
            internal readonly CountdownEvent Arrivals;
            internal readonly ManualResetEventSlim Release;
            internal readonly Thread[] Workers;
            internal readonly bool[] Started;
            internal readonly bool[] Joined;

            internal RetainedWorkerLease(ContainedPowerShellRequest request)
            {
                Request = request;
                Results = new ContainedPowerShellResult[2];
                WorkerFailures = new Exception[2];
                BeforeCalls = new long[2];
                AfterCalls = new long[2];
                ManagedThreadIds = new int[2];
                Arrivals = new CountdownEvent(2);
                Release = new ManualResetEventSlim(false);
                Workers = new Thread[2];
                Started = new bool[2];
                Joined = new bool[2];
            }
        }
    }
}
