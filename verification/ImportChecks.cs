using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Windows.Forms;
using Newtonsoft.Json;
using SteamAuth;
using Steam_Desktop_Authenticator;

// D032 : un import n'est annonce reussi que si SaveAccount l'a enregistre.
internal static class ImportChecks
{
    private const string Password = "mot-de-passe-fictif-import";
    private static int checks;

    internal static int Run()
    {
        var root = Path.Combine(Path.GetTempPath(), "sda-import-checks-" + Guid.NewGuid().ToString("N"));
        var currentDirectory = Environment.CurrentDirectory;
        var cached = CachedManifest.GetValue(null);
        Directory.CreateDirectory(root);
        try
        {
            foreach (var encrypted in new[] { false, true })
            {
                LockedIndexThenRetry(Path.Combine(root, "locked-index-" + encrypted), encrypted);
                IncompleteAccount(Path.Combine(root, "incomplete-" + encrypted), encrypted);
            }
            return checks;
        }
        finally
        {
            CachedManifest.SetValue(null, cached);
            Environment.CurrentDirectory = currentDirectory;
            // Exclusivement le dossier aleatoire de comptes fictifs cree ci-dessus.
            Directory.Delete(root, true);
        }
    }

    private static void LockedIndexThenRetry(string directory, bool encrypted)
    {
        var label = encrypted ? "maFile chiffre" : "maFile en clair";
        var account = Account(1);
        var source = CreateFixture(directory, account, encrypted);
        var before = Snapshot(directory);
        (string Text, MessageBoxIcon Icon) shown;
        using (new FileStream(Path.Combine(directory, "maFiles", "manifest.json"), FileMode.Open, FileAccess.Read, FileShare.Read))
            shown = Import(source, encrypted);
        AssertRefused(shown, before, directory, "index verrouille, " + label);

        shown = Import(source, encrypted);
        Check(shown.Text.StartsWith("Account Imported!", StringComparison.Ordinal) && shown.Icon == MessageBoxIcon.None,
            "Succes annonce apres un enregistrement reel (" + label + ")");
        var stored = Manifest.LoadFromDirectory(Path.Combine(directory, "maFiles")).GetValidatedAccounts(null);
        Check(stored.Length == 2 && stored[1].SharedSecret == account.SharedSecret,
            "Compte importe retrouve a la reouverture (" + label + ")");
        Check(Snapshot(Path.Combine(directory, "source")).All(file => file.Value.SequenceEqual(before[Path.Combine("source", file.Key)])),
            "Source conservee apres un import reussi (" + label + ")");
    }

    private static void IncompleteAccount(string directory, bool encrypted)
    {
        var account = Account(1);
        account.IdentitySecret = null;
        var source = CreateFixture(directory, account, encrypted);
        var before = Snapshot(directory);
        AssertRefused(Import(source, encrypted), before, directory, "compte incomplet, " + (encrypted ? "maFile chiffre" : "maFile en clair"));
    }

    private static void AssertRefused((string Text, MessageBoxIcon Icon) shown, Dictionary<string, byte[]> before, string directory, string label)
    {
        Check(!shown.Text.Contains("Imported", StringComparison.Ordinal) && shown.Icon == MessageBoxIcon.Error,
            "Echec d'import annonce comme une erreur (" + label + ")");
        var after = Snapshot(directory);
        Check(after.Count == before.Count && before.All(file => after.TryGetValue(file.Key, out var bytes) && bytes.SequenceEqual(file.Value)),
            "Source, index et comptes inchanges apres l'echec (" + label + ")");
    }

    // Execute le vrai gestionnaire du bouton, sans afficher de fenetre.
    private static (string Text, MessageBoxIcon Icon) Import(string source, bool encrypted)
    {
        var shown = new List<(string, MessageBoxIcon)>();
        using var form = new ImportAccountForm
        {
            showFileDialog = dialog => { dialog.FileName = source; return DialogResult.OK; },
            showSaveResult = (text, _, _, icon) => { shown.Add((text, icon)); return DialogResult.OK; }
        };
        var password = (TextBox)typeof(ImportAccountForm).GetField("txtBox", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(form);
        password.Text = encrypted ? Password : "";
        typeof(ImportAccountForm).GetMethod("btnImport_Click", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(form, new object[] { form, EventArgs.Empty });
        return shown.Single();
    }

    // maFiles contient deja un compte en clair ; le compte a importer reste dans source.
    private static string CreateFixture(string directory, SteamGuardAccount imported, bool encrypted)
    {
        var accounts = Directory.CreateDirectory(Path.Combine(directory, "maFiles")).FullName;
        var source = Directory.CreateDirectory(Path.Combine(directory, "source")).FullName;
        var existing = Account(0);
        File.WriteAllText(Path.Combine(accounts, "existing.maFile"), JsonConvert.SerializeObject(existing));
        WriteIndex(accounts, false, new Manifest.ManifestEntry { SteamID = existing.Session.SteamID, Filename = "existing.maFile" });

        var entry = new Manifest.ManifestEntry { SteamID = imported.Session.SteamID, Filename = "imported.maFile" };
        var contents = JsonConvert.SerializeObject(imported);
        if (encrypted)
        {
            entry.Salt = FileEncryptor.GetRandomSalt();
            entry.IV = FileEncryptor.GetInitializationVector();
            contents = FileEncryptor.EncryptData(Password, entry.Salt, entry.IV, contents);
        }
        File.WriteAllText(Path.Combine(source, entry.Filename), contents);
        WriteIndex(source, encrypted, entry);

        // Le formulaire lit maFiles dans le dossier courant et l'index deja en cache.
        Environment.CurrentDirectory = directory;
        CachedManifest.SetValue(null, Manifest.LoadFromDirectory(accounts));
        return Path.Combine(source, entry.Filename);
    }

    private static void WriteIndex(string directory, bool encrypted, Manifest.ManifestEntry entry) =>
        File.WriteAllText(Path.Combine(directory, "manifest.json"), JsonConvert.SerializeObject(new Manifest
            { Encrypted = encrypted, FirstRun = false, Entries = new List<Manifest.ManifestEntry> { entry } }));

    private static PropertyInfo CachedManifest =>
        typeof(Manifest).GetProperty("_manifest", BindingFlags.Static | BindingFlags.NonPublic)!;

    private static Dictionary<string, byte[]> Snapshot(string directory) =>
        Directory.GetFiles(directory, "*", SearchOption.AllDirectories)
            .ToDictionary(path => Path.GetRelativePath(directory, path), File.ReadAllBytes);

    // Jeton fictif valable jusqu'en 2100 : aucune reconnexion a Steam n'est demandee.
    private static SteamGuardAccount Account(int index) => new SteamGuardAccount
    {
        AccountName = "fictitious-import-" + index,
        SharedSecret = Convert.ToBase64String(Enumerable.Repeat((byte)(80 + index), 20).ToArray()),
        IdentitySecret = Convert.ToBase64String(Enumerable.Repeat((byte)(90 + index), 20).ToArray()),
        Session = new SessionData
        {
            SteamID = 76561198000003000UL + (ulong)index,
            AccessToken = "e30." + Convert.ToBase64String(Encoding.ASCII.GetBytes("{\"exp\":4102444800}")).TrimEnd('=') + ".fictitious"
        }
    };

    private static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException(label);
        checks++;
        Console.WriteLine("OK: " + label);
    }
}
