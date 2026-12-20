using System;
using System.Collections.Generic;
using System.Management.Automation;

namespace Pspkt.Certification.ProcessContainment.Qualification
{
    public static class ContainmentJsonComparison
    {
        private const int MaximumDepth = 20;

        public static ComparisonResult FindFirstMismatch(
            PSObject expected,
            PSObject actual,
            int depth,
            Func<string, string, bool> stringsDiffer)
        {
            if (stringsDiffer == null)
            {
                throw new ArgumentNullException("stringsDiffer");
            }
            int stringComparisonCalls = 0;
            ComparisonResult comparison = CompareNode(expected, actual, depth, stringsDiffer, ref stringComparisonCalls);
            return new ComparisonResult(comparison.Outcome, comparison.Message, stringComparisonCalls);
        }

        private static ComparisonResult CompareNode(
            object expected,
            object actual,
            int depth,
            Func<string, string, bool> stringsDiffer,
            ref int stringComparisonCalls)
        {
            if (depth > MaximumDepth)
            {
                return Mismatch("JSON depth exceeds the admitted bound.");
            }
            PSObject expectedProperties;
            PSObject actualProperties;
            object expectedValue = UnwrapValue(expected, out expectedProperties);
            object actualValue = UnwrapValue(actual, out actualProperties);
            if (expectedValue == null || actualValue == null)
            {
                return expectedValue == null && actualValue == null
                    ? Matched() : Mismatch("null differs.");
            }
            Array expectedArray = expectedValue as Array;
            if (expectedArray != null)
            {
                Array actualArray = actualValue as Array;
                if (actualArray == null || expectedArray.Length != actualArray.Length)
                {
                    return Mismatch("ordered array length differs.");
                }
                if (expectedArray.Rank != 1 || actualArray.Rank != 1 ||
                    expectedArray.GetLowerBound(0) != 0 || actualArray.GetLowerBound(0) != 0)
                {
                    return RequiresPowerShell();
                }
                for (int index = 0; index < expectedArray.Length; index++)
                {
                    object expectedChild = expectedArray.GetValue(index);
                    object actualChild = actualArray.GetValue(index);
                    ComparisonResult child = CompareNode(expectedChild, actualChild, depth + 1, stringsDiffer, ref stringComparisonCalls);
                    if (child.Outcome != ComparisonOutcome.Matched)
                    {
                        return child;
                    }
                }
                return Matched();
            }
            if (expectedValue.GetType() == typeof(PSCustomObject))
            {
                if (actualValue.GetType() != typeof(PSCustomObject))
                {
                    return Mismatch("object type differs.");
                }
                if (expectedProperties == null || actualProperties == null)
                {
                    return RequiresPowerShell();
                }
                List<string> expectedNames = new List<string>();
                foreach (PSPropertyInfo property in expectedProperties.Properties)
                {
                    expectedNames.Add(property.Name);
                }
                List<string> actualNames = new List<string>();
                foreach (PSPropertyInfo property in actualProperties.Properties)
                {
                    actualNames.Add(property.Name);
                }
                if (expectedNames.Count != actualNames.Count)
                {
                    return Mismatch("exact property inventory differs.");
                }
                HashSet<string> actualSet = new HashSet<string>(StringComparer.Ordinal);
                foreach (string name in actualNames)
                {
                    if (!actualSet.Add(name))
                    {
                        return Mismatch("duplicate property.");
                    }
                }
                foreach (string name in expectedNames)
                {
                    if (!actualSet.Contains(name))
                    {
                        return Mismatch("missing property " + name);
                    }
                }
                foreach (string name in expectedNames)
                {
                    PSPropertyInfo expectedProperty = expectedProperties.Properties[name];
                    PSPropertyInfo actualProperty = actualProperties.Properties[name];
                    if (expectedProperty == null || actualProperty == null ||
                        expectedProperty.GetType() != typeof(PSNoteProperty) ||
                        actualProperty.GetType() != typeof(PSNoteProperty))
                    {
                        return RequiresPowerShell();
                    }
                    object expectedChild = expectedProperty.Value;
                    object actualChild = actualProperty.Value;
                    ComparisonResult child = CompareNode(expectedChild, actualChild, depth + 1, stringsDiffer, ref stringComparisonCalls);
                    if (child.Outcome != ComparisonOutcome.Matched)
                    {
                        return child;
                    }
                }
                return Matched();
            }
            string expectedString = expectedValue as string;
            if (expectedString != null)
            {
                string actualString = actualValue as string;
                if (actualString == null)
                {
                    return Mismatch("string differs.");
                }
                stringComparisonCalls++;
                if (stringsDiffer(expectedString, actualString))
                {
                    return Mismatch("string differs.");
                }
                return Matched();
            }
            if (expectedValue is bool)
            {
                if (!(actualValue is bool) || (bool)expectedValue != (bool)actualValue)
                {
                    return Mismatch("boolean differs.");
                }
                return Matched();
            }
            if ((expectedValue is int || expectedValue is long) &&
                (actualValue is int || actualValue is long))
            {
                long expectedInteger = expectedValue is int ? (int)expectedValue : (long)expectedValue;
                long actualInteger = actualValue is int ? (int)actualValue : (long)actualValue;
                return expectedInteger == actualInteger ? Matched() : Mismatch("integer differs.");
            }
            return RequiresPowerShell();
        }

        private static ComparisonResult Matched()
        {
            return new ComparisonResult(ComparisonOutcome.Matched, null, 0);
        }

        private static ComparisonResult Mismatch(string message)
        {
            return new ComparisonResult(ComparisonOutcome.Mismatch, message, 0);
        }

        private static ComparisonResult RequiresPowerShell()
        {
            return new ComparisonResult(ComparisonOutcome.RequiresPowerShell, null, 0);
        }

        private static object UnwrapValue(object value, out PSObject properties)
        {
            properties = null;
            PSObject wrapper = value as PSObject;
            while (wrapper != null)
            {
                object baseValue = wrapper.BaseObject;
                if (baseValue != null && baseValue.GetType() == typeof(PSCustomObject))
                {
                    properties = wrapper;
                    return baseValue;
                }
                if (object.ReferenceEquals(baseValue, wrapper))
                {
                    return wrapper;
                }
                value = baseValue;
                wrapper = value as PSObject;
            }
            return value;
        }

        public enum ComparisonOutcome
        {
            Matched = 0,
            Mismatch = 1,
            RequiresPowerShell = 2
        }

        public sealed class ComparisonResult
        {
            internal ComparisonResult(ComparisonOutcome outcome, string message, int stringComparisonCalls)
            {
                Outcome = outcome;
                Message = message;
                StringComparisonCalls = stringComparisonCalls;
            }

            public string Message { get; private set; }
            public ComparisonOutcome Outcome { get; private set; }
            public int StringComparisonCalls { get; private set; }
        }
    }
}
