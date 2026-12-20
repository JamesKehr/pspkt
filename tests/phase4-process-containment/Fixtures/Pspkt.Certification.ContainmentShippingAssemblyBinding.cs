using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
#if PSPKT_CORE
using System.Runtime.Loader;
#endif

namespace Pspkt.Certification.ProcessContainment.Qualification
{
    public sealed class ShippingAssemblyBinding
    {
        private const int MaximumImageBytes = 16777216;
        private const int MaximumCallbackRecords = 32;
        private const int MaximumRecordFieldLength = 512;
        private const string RequestTypeName = "Pspkt.Certification.ProcessContainment.ContainedPowerShellRequest";
        private const string DriverTypeName = "Pspkt.Certification.ProcessContainment.Qualification.ShippingRunDriver";
        private const string DriverEntryName = "RunFixedShipping";

        private static int s_shippingPairAttempted;

        private readonly object _stateLock = new object();
        private readonly string _expectedDriverFullName;
#if !PSPKT_CORE
        private readonly Guid _expectedDriverMvid;
#endif
        private readonly List<string> _callbackRecords = new List<string>();
        private Assembly _retainedProduction;
        private Assembly _retainedDriver;
#if !PSPKT_CORE
        private Assembly _provisionalRequester;
#endif
        private MethodInfo _driverEntry;
#if !PSPKT_CORE
        private bool _loadingDriver;
#endif
        private bool _registered;
        private bool _bindingFailed;
        private bool _retired;

        private ShippingAssemblyBinding(string expectedDriverFullName, Guid expectedDriverMvid)
        {
            _expectedDriverFullName = expectedDriverFullName;
#if !PSPKT_CORE
            _expectedDriverMvid = expectedDriverMvid;
#endif
        }

        public Assembly DriverAssembly
        {
            get
            {
                lock (_stateLock)
                {
                    EnsureBound();
                    return _retainedDriver;
                }
            }
        }

        public MethodInfo DriverEntry
        {
            get
            {
                lock (_stateLock)
                {
                    EnsureBound();
                    return _driverEntry;
                }
            }
        }

        public Assembly ProductionAssembly
        {
            get
            {
                lock (_stateLock)
                {
                    EnsureBound();
                    return _retainedProduction;
                }
            }
        }

        public string[] RealCallbackRecords
        {
            get
            {
                lock (_stateLock)
                {
                    return _callbackRecords.ToArray();
                }
            }
        }

        public static ShippingAssemblyBinding LoadShippingPair(
            byte[] productionImageBytes,
            int expectedProductionLength,
            string expectedProductionSha256,
            string expectedProductionFullName,
            string expectedProductionMvid,
            string[] expectedProductionReferences,
            byte[] driverImageBytes,
            int expectedDriverLength,
            string expectedDriverSha256,
            string expectedDriverFullName,
            string expectedDriverMvid,
            string[] expectedDriverReferences)
        {
            if (Interlocked.Exchange(ref s_shippingPairAttempted, 1) != 0)
            {
                throw new InvalidOperationException("The shipping pair has already been attempted in this host.");
            }

            byte[] retainedProductionBytes = RetainVerifiedImage(
                productionImageBytes, expectedProductionLength, expectedProductionSha256);
            byte[] retainedDriverBytes = RetainVerifiedImage(
                driverImageBytes, expectedDriverLength, expectedDriverSha256);
            ValidateFullName(expectedProductionFullName);
            ValidateFullName(expectedDriverFullName);
            if (string.Equals(expectedProductionFullName, expectedDriverFullName, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("The production and driver identities must differ.");
            }
            Guid productionMvid = ParseMvid(expectedProductionMvid);
            Guid driverMvid = ParseMvid(expectedDriverMvid);
            string[] productionReferences = RetainExpectedReferences(
                expectedProductionReferences, null);
            string[] driverReferences = RetainExpectedReferences(
                expectedDriverReferences, expectedProductionFullName);
            RejectPreexistingImageIdentities(expectedProductionFullName, expectedDriverFullName);

            ShippingAssemblyBinding binding = new ShippingAssemblyBinding(expectedDriverFullName, driverMvid);
            try
            {
#if PSPKT_CORE
                using (MemoryStream productionStream = new MemoryStream(retainedProductionBytes, false))
                {
                    binding._retainedProduction = AssemblyLoadContext.Default.LoadFromStream(productionStream);
                }
                if (!object.ReferenceEquals(
                    AssemblyLoadContext.GetLoadContext(binding._retainedProduction), AssemblyLoadContext.Default))
                {
                    throw new InvalidOperationException("The retained production image did not load in Default.");
                }
#else
                binding._retainedProduction = Assembly.Load(retainedProductionBytes);
#endif
                ValidateLoadedImage(binding._retainedProduction, expectedProductionFullName,
                    productionMvid, productionReferences);
                if (binding._retainedProduction.GetType(RequestTypeName, true, false).Assembly !=
                    binding._retainedProduction)
                {
                    throw new InvalidOperationException("The request type belongs to another production assembly.");
                }

#if PSPKT_CORE
                AssemblyLoadContext.Default.Resolving += binding.ResolveCore;
#else
                AppDomain.CurrentDomain.AssemblyResolve += binding.ResolveDesktop;
#endif
                binding._registered = true;
#if PSPKT_CORE
                using (MemoryStream driverStream = new MemoryStream(retainedDriverBytes, false))
                {
                    binding._retainedDriver = AssemblyLoadContext.Default.LoadFromStream(driverStream);
                }
#else
                lock (binding._stateLock)
                {
                    binding._loadingDriver = true;
                }
                try
                {
                    binding._retainedDriver = Assembly.Load(retainedDriverBytes);
                }
                finally
                {
                    lock (binding._stateLock)
                    {
                        binding._loadingDriver = false;
                    }
                }
#endif
#if !PSPKT_CORE
                lock (binding._stateLock)
                {
                    if (binding._bindingFailed ||
                        (binding._provisionalRequester != null &&
                         !object.ReferenceEquals(binding._provisionalRequester, binding._retainedDriver)))
                    {
                        throw new InvalidOperationException("The driver resolver admitted an invalid requester.");
                    }
                }
#endif
#if PSPKT_CORE
                if (!object.ReferenceEquals(
                    AssemblyLoadContext.GetLoadContext(binding._retainedDriver), AssemblyLoadContext.Default))
                {
                    throw new InvalidOperationException("The retained driver image did not load in Default.");
                }
#endif
                ValidateLoadedImage(binding._retainedDriver, expectedDriverFullName,
                    driverMvid, driverReferences);
                Type driverType = binding._retainedDriver.GetType(DriverTypeName, true, false);
                if (!object.ReferenceEquals(driverType.Assembly, binding._retainedDriver))
                {
                    throw new InvalidOperationException("The driver type belongs to another assembly.");
                }
                Type requestType = binding._retainedProduction.GetType(RequestTypeName, true, false);
                MethodInfo[] publicMethods = driverType.GetMethods(
                    BindingFlags.DeclaredOnly | BindingFlags.Public | BindingFlags.Static);
                for (int index = 0; index < publicMethods.Length; index++)
                {
                    if (!string.Equals(publicMethods[index].Name, DriverEntryName, StringComparison.Ordinal))
                    {
                        continue;
                    }
                    if (binding._driverEntry != null)
                    {
                        throw new InvalidOperationException("The driver has multiple public shipping entries.");
                    }
                    binding._driverEntry = publicMethods[index];
                }
                if (binding._driverEntry == null || binding._driverEntry.ReturnType != typeof(string[]))
                {
                    throw new InvalidOperationException("The fixed public shipping entry is missing.");
                }
                ParameterInfo[] parameters = binding._driverEntry.GetParameters();
                if (parameters.Length != 3 || parameters[0].ParameterType != typeof(string) ||
                    !object.ReferenceEquals(parameters[1].ParameterType, requestType) ||
                    !object.ReferenceEquals(parameters[1].ParameterType.Assembly, binding._retainedProduction) ||
                    parameters[2].ParameterType != typeof(long))
                {
                    throw new InvalidOperationException("The driver entry does not bind the retained request type.");
                }
                lock (binding._stateLock)
                {
                    binding.EnsureBound();
                }
                return binding;
            }
            catch
            {
                binding.DetachOwnedResolver();
                throw;
            }
        }

        public void RetireShippingBinding()
        {
            lock (_stateLock)
            {
#if !PSPKT_CORE
                if (_loadingDriver)
                {
                    throw new InvalidOperationException("The driver load is still in progress.");
                }
#endif
                if (_retired)
                {
                    return;
                }
                _retired = true;
                DetachOwnedResolver();
            }
        }

        public string[] RunFixedBindingRejections()
        {
            lock (_stateLock)
            {
                EnsureBound();
                List<string> vectors = new List<string>();
#if PSPKT_CORE
                RequireDecision(
                    DecideCore(_retainedProduction.FullName, AssemblyLoadContext.Default,
                        AssemblyLoadContext.Default, _retainedProduction),
                    BindingDecision.ReturnProduction, "CoreExactContext", vectors);
                RequireDecision(
                    DecideCore(_expectedDriverFullName, AssemblyLoadContext.Default,
                        AssemblyLoadContext.Default, _retainedProduction),
                    BindingDecision.IgnoreUnrelatedName, "CoreWrongName", vectors);
                RequireDecision(
                    DecideCore(_retainedProduction.FullName, null,
                        AssemblyLoadContext.Default, _retainedProduction),
                    BindingDecision.RejectProductionRequest, "CoreNullContext", vectors);
                RequireDecision(
                    DecideCore(_retainedProduction.FullName, new AssemblyLoadContext("SyntheticVector", false),
                        AssemblyLoadContext.Default, _retainedProduction),
                    BindingDecision.RejectProductionRequest, "CoreWrongContext", vectors);
#else
                RequireDecision(
                    DecideDesktop(_retainedProduction.FullName, _retainedDriver,
                        _retainedProduction, _retainedDriver, _expectedDriverFullName,
                        _expectedDriverMvid, false),
                    BindingDecision.ReturnProduction, "DesktopExactRequester", vectors);
                RequireDecision(
                    DecideDesktop(_expectedDriverFullName, _retainedDriver,
                        _retainedProduction, _retainedDriver, _expectedDriverFullName,
                        _expectedDriverMvid, false),
                    BindingDecision.IgnoreUnrelatedName, "DesktopWrongName", vectors);
                RequireDecision(
                    DecideDesktop(_retainedProduction.FullName, typeof(ShippingAssemblyBinding).Assembly,
                        _retainedProduction, _retainedDriver, _expectedDriverFullName,
                        _expectedDriverMvid, false),
                    BindingDecision.RejectProductionRequest, "DesktopWrongRequester", vectors);
                RequireDecision(
                    DecideDesktop(_retainedProduction.FullName, null,
                        _retainedProduction, _retainedDriver, _expectedDriverFullName,
                        _expectedDriverMvid, true),
                    BindingDecision.ReturnProvisionalNull, "DesktopNullInsideSyntheticWindow", vectors);
                RequireDecision(
                    DecideDesktop(_retainedProduction.FullName, null,
                        _retainedProduction, _retainedDriver, _expectedDriverFullName,
                        _expectedDriverMvid, false),
                    BindingDecision.RejectProductionRequest, "DesktopNullOutsideWindow", vectors);
                RequireDecision(
                    DecideDesktop(_retainedProduction.FullName, _retainedDriver,
                        _retainedProduction, null, _expectedDriverFullName,
                        _expectedDriverMvid, true),
                    BindingDecision.ReturnProvisionalRequester, "DesktopPreparedRequesterSyntheticWindow", vectors);
#endif
                return vectors.ToArray();
            }
        }

#if !PSPKT_CORE
        private static BindingDecision DecideDesktop(
            string requestedFullName, Assembly requester, Assembly production, Assembly driver,
            string expectedDriverFullName, Guid expectedDriverMvid, bool loadingDriver)
        {
            if (!string.Equals(requestedFullName, production.FullName, StringComparison.Ordinal))
            {
                return BindingDecision.IgnoreUnrelatedName;
            }
            if (loadingDriver)
            {
                if (requester == null)
                {
                    return BindingDecision.ReturnProvisionalNull;
                }
                return string.Equals(requester.FullName, expectedDriverFullName, StringComparison.Ordinal) &&
                       requester.ManifestModule.ModuleVersionId == expectedDriverMvid
                    ? BindingDecision.ReturnProvisionalRequester
                    : BindingDecision.RejectProductionRequest;
            }
            return requester != null && object.ReferenceEquals(requester, driver)
                ? BindingDecision.ReturnProduction
                : BindingDecision.RejectProductionRequest;
        }
#endif

#if PSPKT_CORE
        private static BindingDecision DecideCore(
            string requestedFullName, AssemblyLoadContext requestedContext,
            AssemblyLoadContext expectedContext, Assembly production)
        {
            if (!string.Equals(requestedFullName, production.FullName, StringComparison.Ordinal))
            {
                return BindingDecision.IgnoreUnrelatedName;
            }
            return object.ReferenceEquals(requestedContext, expectedContext)
                ? BindingDecision.ReturnProduction
                : BindingDecision.RejectProductionRequest;
        }
#endif

        private void DetachOwnedResolver()
        {
            lock (_stateLock)
            {
                if (!_registered)
                {
                    return;
                }
#if PSPKT_CORE
                AssemblyLoadContext.Default.Resolving -= ResolveCore;
#else
                AppDomain.CurrentDomain.AssemblyResolve -= ResolveDesktop;
#endif
                _registered = false;
            }
        }

        private void EnsureBound()
        {
            if (_bindingFailed || _retired || !_registered ||
#if !PSPKT_CORE
                _loadingDriver ||
#endif
                _retainedProduction == null || _retainedDriver == null || _driverEntry == null)
            {
                throw new InvalidOperationException("The retained shipping binding is not active and verified.");
            }
        }

        private void RecordActualCallback(
            string requestedFullName, string requestingIdentity, BindingDecision decision)
        {
            if (_callbackRecords.Count == MaximumCallbackRecords)
            {
                _bindingFailed = true;
                return;
            }
            _callbackRecords.Add("RealCallback|" + LimitRecordField(requestedFullName) + "|" +
                LimitRecordField(requestingIdentity) + "|" + decision.ToString() + "|" +
                (decision == BindingDecision.ReturnProduction ||
                 decision == BindingDecision.ReturnProvisionalNull ||
                 decision == BindingDecision.ReturnProvisionalRequester ? "RetainedProduction" : "Null"));
        }

#if PSPKT_CORE
        private Assembly ResolveCore(AssemblyLoadContext context, AssemblyName requestedName)
        {
            lock (_stateLock)
            {
                string requestedFullName = requestedName == null ? null : requestedName.FullName;
                BindingDecision decision = DecideCore(requestedFullName, context,
                    AssemblyLoadContext.Default, _retainedProduction);
                RecordActualCallback(requestedFullName,
                    object.ReferenceEquals(context, AssemblyLoadContext.Default) ? "Default" : "OtherContext",
                    decision);
                if (decision == BindingDecision.RejectProductionRequest)
                {
                    _bindingFailed = true;
                }
                return !_bindingFailed && decision == BindingDecision.ReturnProduction
                    ? _retainedProduction : null;
            }
        }
#else
        private Assembly ResolveDesktop(object sender, ResolveEventArgs arguments)
        {
            lock (_stateLock)
            {
                string requestedFullName = arguments == null ? null : arguments.Name;
                Assembly requester = arguments == null ? null : arguments.RequestingAssembly;
                BindingDecision decision;
                try
                {
                    decision = DecideDesktop(requestedFullName, requester, _retainedProduction,
                        _retainedDriver, _expectedDriverFullName, _expectedDriverMvid, _loadingDriver);
                }
                catch (Exception)
                {
                    _bindingFailed = true;
                    RecordActualCallback(requestedFullName,
                        requester == null ? "NullRequester" : requester.FullName,
                        BindingDecision.RejectProductionRequest);
                    return null;
                }
                if (decision == BindingDecision.ReturnProvisionalRequester)
                {
                    if (_provisionalRequester != null &&
                        !object.ReferenceEquals(_provisionalRequester, requester))
                    {
                        _bindingFailed = true;
                        decision = BindingDecision.RejectProductionRequest;
                    }
                    else
                    {
                        _provisionalRequester = requester;
                    }
                }
                if (decision == BindingDecision.RejectProductionRequest)
                {
                    _bindingFailed = true;
                }
                RecordActualCallback(requestedFullName,
                    requester == null ? "NullRequester" : requester.FullName, decision);
                return !_bindingFailed &&
                    (decision == BindingDecision.ReturnProduction ||
                     decision == BindingDecision.ReturnProvisionalNull ||
                     decision == BindingDecision.ReturnProvisionalRequester)
                    ? _retainedProduction : null;
            }
        }
#endif

        private static string LimitRecordField(string field)
        {
            if (field == null)
            {
                return "<null>";
            }
            return field.Length <= MaximumRecordFieldLength
                ? field : field.Substring(0, MaximumRecordFieldLength);
        }

        private static Guid ParseMvid(string expectedMvid)
        {
            Guid parsed;
            if (expectedMvid == null || !Guid.TryParseExact(expectedMvid, "D", out parsed) ||
                parsed == Guid.Empty || !string.Equals(
                    parsed.ToString("D"), expectedMvid, StringComparison.Ordinal))
            {
                throw new ArgumentException("An operator-pinned canonical MVID is required.", "expectedMvid");
            }
            return parsed;
        }

        private static void RejectPreexistingImageIdentities(string productionName, string driverName)
        {
            Assembly[] loadedAssemblies = AppDomain.CurrentDomain.GetAssemblies();
            for (int index = 0; index < loadedAssemblies.Length; index++)
            {
                if (string.Equals(loadedAssemblies[index].FullName, productionName, StringComparison.Ordinal) ||
                    string.Equals(loadedAssemblies[index].FullName, driverName, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("A shipping image identity was already loaded.");
                }
            }
        }

        private static string[] RetainExpectedReferences(string[] expectedReferences, string productionName)
        {
            if (expectedReferences == null || expectedReferences.Length > 32)
            {
                throw new ArgumentException("A bounded reference manifest is required.", "expectedReferences");
            }
            string[] references = (string[])expectedReferences.Clone();
            int productionCount = 0;
            for (int index = 0; index < references.Length; index++)
            {
                ValidateFullName(references[index]);
                if (string.Equals(references[index], productionName, StringComparison.Ordinal))
                {
                    productionCount++;
                }
                else if (!IsFrameworkReference(new AssemblyName(references[index]).Name))
                {
                    throw new InvalidOperationException("The reference manifest includes an unadmitted non-framework image.");
                }
                for (int previous = 0; previous < index; previous++)
                {
                    if (string.Equals(references[index], references[previous], StringComparison.Ordinal))
                    {
                        throw new InvalidOperationException("The reference manifest contains a duplicate.");
                    }
                }
            }
            if (productionName != null && productionCount != 1)
            {
                throw new InvalidOperationException("The driver must explicitly reference the admitted production identity once.");
            }
            return references;
        }

        private static bool IsFrameworkReference(string simpleName)
        {
            return string.Equals(simpleName, "mscorlib", StringComparison.Ordinal) ||
                string.Equals(simpleName, "netstandard", StringComparison.Ordinal) ||
                string.Equals(simpleName, "System", StringComparison.Ordinal) ||
                simpleName.StartsWith("System.", StringComparison.Ordinal) ||
                string.Equals(simpleName, "Microsoft.CSharp", StringComparison.Ordinal) ||
                string.Equals(simpleName, "Microsoft.VisualBasic", StringComparison.Ordinal) ||
                simpleName.StartsWith("Microsoft.Win32.", StringComparison.Ordinal);
        }

        private static byte[] RetainVerifiedImage(byte[] imageBytes, int expectedLength, string expectedSha256)
        {
            if (imageBytes == null || expectedLength <= 0 || expectedLength > MaximumImageBytes ||
                imageBytes.Length != expectedLength || expectedSha256 == null ||
                expectedSha256.Length != 64)
            {
                throw new ArgumentException("Image bytes, length or operator-pinned digest are malformed.");
            }
            for (int index = 0; index < expectedSha256.Length; index++)
            {
                char character = expectedSha256[index];
                if (!((character >= '0' && character <= '9') ||
                      (character >= 'a' && character <= 'f')))
                {
                    throw new ArgumentException("The image digest must be lowercase SHA256.");
                }
            }
            byte[] retained = (byte[])imageBytes.Clone();
            using (SHA256 hasher = SHA256.Create())
            {
                string actualSha256 = BitConverter.ToString(hasher.ComputeHash(retained))
                    .Replace("-", "").ToLowerInvariant();
                if (!string.Equals(actualSha256, expectedSha256, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("The retained image digest differs from its admitted manifest.");
                }
            }
            return retained;
        }

        private static void RequireDecision(
            BindingDecision actual, BindingDecision expected, string name, List<string> vectors)
        {
            if (actual != expected)
            {
                throw new InvalidOperationException("A fixed shipping binding rejection vector failed: " + name);
            }
            vectors.Add("TestVector|" + name + "|" + actual.ToString());
        }

        private static void ValidateFullName(string fullName)
        {
            if (string.IsNullOrEmpty(fullName) || fullName.Length > MaximumRecordFieldLength ||
                !string.Equals(new AssemblyName(fullName).FullName, fullName, StringComparison.Ordinal))
            {
                throw new ArgumentException("A canonical operator-pinned assembly full name is required.");
            }
        }

        private static void ValidateLoadedImage(
            Assembly loadedImage, string expectedFullName, Guid expectedMvid, string[] expectedReferences)
        {
            if (loadedImage == null ||
                !string.Equals(loadedImage.FullName, expectedFullName, StringComparison.Ordinal) ||
                loadedImage.ManifestModule.ModuleVersionId != expectedMvid)
            {
                throw new InvalidOperationException("The loaded shipping image identity differs from its admitted manifest.");
            }
            AssemblyName[] actualReferences = loadedImage.GetReferencedAssemblies();
            if (actualReferences.Length != expectedReferences.Length)
            {
                throw new InvalidOperationException("The shipping image reference count differs from its admitted manifest.");
            }
            HashSet<string> actualNames = new HashSet<string>(StringComparer.Ordinal);
            for (int index = 0; index < actualReferences.Length; index++)
            {
                if (!actualNames.Add(actualReferences[index].FullName))
                {
                    throw new InvalidOperationException("The shipping image has duplicate assembly references.");
                }
            }
            for (int index = 0; index < expectedReferences.Length; index++)
            {
                if (!actualNames.Contains(expectedReferences[index]))
                {
                    throw new InvalidOperationException("The shipping image reference inventory differs from its admitted manifest.");
                }
            }
        }

        private enum BindingDecision
        {
            IgnoreUnrelatedName,
            RejectProductionRequest,
            ReturnProduction,
            ReturnProvisionalNull,
            ReturnProvisionalRequester
        }
    }
}
