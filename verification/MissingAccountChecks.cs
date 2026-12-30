using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Newtonsoft.Json;
using SteamAuth;
using Steam_Desktop_Authenticator;

// B39-02 : un maFile absent au chargement garde sa reference dans l'index.
internal static class MissingAccountChecks
{
    private const string Password = "mot-de-passe-fictif-absence";
    private const string OtherPassword = "autre-mot-de-passe-fictif-absence";
    private static int checks;

    internal static int Run()
    {
        var root = Path.Combine(Path.GetTempPath(), "sda-missing-checks-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            foreach (var password in new[] { null, Password })
            {
                var kind = password == null ? "clair" : "chiffre";
                KeepReferenceAcrossSaves(Path.Combine(root, "saves-" + kind), password, kind);
                KeepAllReferences(Path.Combine(root, "all-" + kind), password, kind);
                RefuseEncryptionChange(Path.Combine(root, "encryption-" + kind), password, kind);
                ReplaceMissingAccount(Path.Combine(root, "replace-" + kind), password, kind);
            }
            RefuseUnverifiablePassword(Path.Combine(root, "unverifiable"));
            RefuseDuplicateReference(Path.Combine(root, "duplicate"));
            RecoverMissingAccount(Path.Combine(root, "recover"));
            TransferMissingAccount(Path.Combine(root, "transfer"));
            return checks;
        }
        finally
        {
            // Exclusivement le dossier aleatoire de comptes fictifs cree ci-dessus.
            Directory.Delete(root, true);
        }
    }

    private static void KeepReferenceAcrossSaves(string directory, string password, string kind)
    {
        var fixture = CreateFixture(directory, password, 4);
        var restore = Hide(fixture, 1);
        var manifest = Manifest.LoadFromDirectory(directory);
        Check(Names(manifest.GetValidatedAccounts(password)) == "0,2,3", "Autres comptes lisibles malgre un maFile absent (" + kind + ")");

        // Meme sequence que l'ouverture de la fenetre principale.
        manifest.FirstRun = false;
        Check(manifest.Save() && Index(directory) == fixture.Index, "Sauvegarde automatique conserve l'index complet (" + kind + ")");

        var refreshed = Account(0);
        refreshed.Session.AccessToken = "nouvelle-session-fictive";
        Check(manifest.SaveAccount(refreshed, password != null, password) && Kept(directory, fixture, 1),
            "Reconnexion d'un autre compte conserve la reference absente (" + kind + ")");
        Check(manifest.SaveAccount(Account(4), password != null, password) && Kept(directory, fixture, 1),
            "Ajout d'un compte conserve la reference absente (" + kind + ")");
        Check(manifest.RemoveAccount(Account(3)) && Kept(directory, fixture, 1),
            "Retrait d'un autre compte conserve la reference absente (" + kind + ")");
        // Comptes affiches : 0, 2, 4. Le deplacement ignore le compte absent.
        manifest.MoveEntry(2, 0);
        Check(Names(manifest.GetValidatedAccounts(password)) == "4,0,2" && Kept(directory, fixture, 1),
            "Deplacement selon les comptes affiches sans oublier l'absent (" + kind + ")");
        manifest.MoveEntry(3, 0);
        Check(Names(manifest.GetValidatedAccounts(password)) == "4,0,2", "Position hors des comptes affiches ignoree (" + kind + ")");

        restore();
        Check(Names(Manifest.LoadFromDirectory(directory).GetValidatedAccounts(password).OrderBy(a => a.AccountName)) == "0,1,2,4",
            "Compte retrouve des le retour de son maFile (" + kind + ")");
    }

    private static void KeepAllReferences(string directory, string password, string kind)
    {
        var fixture = CreateFixture(directory, password, 2);
        var restore = Hide(fixture, 0, 1);
        var manifest = Manifest.LoadFromDirectory(directory);
        Check(manifest.Encrypted == (password != null) && manifest.Save() && Index(directory) == fixture.Index,
            "Tous les maFiles absents : references et mode de chiffrement conserves (" + kind + ")");
        restore();
        Check(Names(Manifest.LoadFromDirectory(directory).GetValidatedAccounts(password)) == "0,1",
            "Tous les comptes lisibles au retour des maFiles (" + kind + ")");
    }

    private static void RefuseEncryptionChange(string directory, string password, string kind)
    {
        var fixture = CreateFixture(directory, password, 2);
        var restore = Hide(fixture, 1);
        var manifest = Manifest.LoadFromDirectory(directory);
        var present = File.ReadAllBytes(fixture.Path(0));
        Check(!manifest.ChangeEncryptionKey(password, OtherPassword) && manifest.MissingFileHint.Length > 0 &&
            Index(directory) == fixture.Index && File.ReadAllBytes(fixture.Path(0)).SequenceEqual(present),
            "Changement de chiffrement refuse et explique tant qu'un maFile manque (" + kind + ")");
        restore();
        Check(manifest.MissingFileHint.Length == 0 && manifest.ChangeEncryptionKey(password, OtherPassword) &&
            Names(Manifest.LoadFromDirectory(directory).GetValidatedAccounts(OtherPassword)) == "0,1",
            "Changement de chiffrement possible au retour du maFile (" + kind + ")");
    }

    private static void ReplaceMissingAccount(string directory, string password, string kind)
    {
        var fixture = CreateFixture(directory, password, 2);
        Hide(fixture, 1);
        var manifest = Manifest.LoadFromDirectory(directory);
        Check(manifest.SaveAccount(Account(1), password != null, password), "Compte absent enregistre de nouveau (" + kind + ")");
        manifest = Manifest.LoadFromDirectory(directory);
        Check(manifest.Entries.Count == 2 && Names(manifest.GetValidatedAccounts(password)) == "0,1",
            "Ancienne reference remplacee sans doublon (" + kind + ")");
    }

    private static void RefuseDuplicateReference(string directory)
    {
        var fixture = CreateFixture(directory, null, 2);
        Hide(fixture, 0);
        var manifest = Manifest.LoadFromDirectory(directory);
        manifest.Entries[0].SteamID = manifest.Entries[1].SteamID;
        Check(!manifest.SaveAccount(Account(1), false) && !File.Exists(fixture.Path(0)) && Index(directory) == fixture.Index,
            "Refus du doublon avant de recreer un fichier absent pour un compte deja present");
    }

    private static void RefuseUnverifiablePassword(string directory)
    {
        var fixture = CreateFixture(directory, Password, 2);
        var restore = Hide(fixture, 0, 1);
        var manifest = Manifest.LoadFromDirectory(directory);
        Check(manifest.CannotVerifyPasskey() && !manifest.VerifyPasskey(OtherPassword),
            "Mot de passe non verifiable signale quand tous les maFiles manquent");
        Check(!manifest.SaveAccount(Account(4), true, OtherPassword) && !manifest.SaveAccount(Account(4), false) && Index(directory) == fixture.Index,
            "Ajout refuse plutot que de melanger deux mots de passe");
        Throws(() => TransferBackup.RecoverAccount(directory, manifest, Account(1), OtherPassword),
            "Recuperation refusee si aucun autre compte ne prouve le mot de passe");
        restore();
        Check(Names(Manifest.LoadFromDirectory(directory).GetValidatedAccounts(Password)) == "0,1",
            "Comptes intacts apres ces refus");
    }

    private static void RecoverMissingAccount(string directory)
    {
        var fixture = CreateFixture(directory, Password, 3);
        Hide(fixture, 1);
        var restore = Hide(fixture, 2);
        var manifest = Manifest.LoadFromDirectory(directory);
        Check(TransferBackup.ValidateRecovery(directory, manifest, Account(1), Password),
            "Recuperation d'un compte au maFile absent soumise a confirmation");
        TransferBackup.RecoverAccount(directory, manifest, Account(1), Password);
        Check(Kept(directory, fixture, 2) && Directory.GetFiles(directory, "manifest.json.before-recovery-*.bak")
            .Select(File.ReadAllText).SequenceEqual(new[] { fixture.Index }),
            "Recuperation conserve l'autre reference absente et une copie de l'index");
        restore();
        Check(Names(Manifest.LoadFromDirectory(directory).GetValidatedAccounts(Password)) == "0,1,2",
            "Compte recupere et compte de retour lisibles ensemble");
    }

    private static void TransferMissingAccount(string directory)
    {
        var fixture = CreateFixture(directory, Password, 1);
        var restore = Hide(fixture, 0);
        var manifest = Manifest.LoadFromDirectory(directory);
        Check(!manifest.CannotVerifyPasskey(Account(0).Session.SteamID), "Seul compte absent remplacable avec un nouveau mot de passe");
        TransferBackup.SaveAccount(directory, manifest, Account(0), OtherPassword);
        restore();
        manifest = Manifest.LoadFromDirectory(directory);
        Check(manifest.Entries.Count == 1 && Names(manifest.GetValidatedAccounts(OtherPassword)) == "0" &&
            File.Exists(fixture.Path(0)), "Transfert remplace la reference sans ecraser l'ancien maFile a son retour");

        fixture = CreateFixture(Path.Combine(directory, "plaintext"), null, 1);
        Hide(fixture, 0);
        manifest = Manifest.LoadFromDirectory(fixture.Directory);
        Throws(() => TransferBackup.SaveAccount(fixture.Directory, manifest, Account(4), Password),
            "Transfert chiffre refuse tant qu'un compte absent est reference en clair");
        Check(Index(fixture.Directory) == fixture.Index, "Index en clair inchange apres ce refus");
    }

    private static Fixture CreateFixture(string directory, string password, int count)
    {
        Directory.CreateDirectory(directory);
        var entries = new List<Manifest.ManifestEntry>();
        for (var i = 0; i < count; i++)
        {
            var entry = new Manifest.ManifestEntry
            {
                SteamID = Account(i).Session.SteamID, Filename = "fictitious-missing-" + i + ".maFile",
                Salt = password == null ? null : FileEncryptor.GetRandomSalt(),
                IV = password == null ? null : FileEncryptor.GetInitializationVector()
            };
            var contents = JsonConvert.SerializeObject(Account(i));
            if (password != null) contents = FileEncryptor.EncryptData(password, entry.Salt, entry.IV, contents);
            File.WriteAllText(Path.Combine(directory, entry.Filename), contents);
            entries.Add(entry);
        }
        File.WriteAllText(Path.Combine(directory, "manifest.json"), JsonConvert.SerializeObject(new Manifest
            { Encrypted = password != null, FirstRun = false, Entries = entries }));
        return new Fixture(directory, Index(directory), entries);
    }

    // Simule un fichier temporairement absent ; l'action retournee le remet en place.
    private static Action Hide(Fixture fixture, params int[] indexes)
    {
        var contents = indexes.ToDictionary(fixture.Path, index => File.ReadAllBytes(fixture.Path(index)));
        foreach (var path in contents.Keys) File.Delete(path);
        return () => { foreach (var file in contents) File.WriteAllBytes(file.Key, file.Value); };
    }

    private static bool Kept(string directory, Fixture fixture, int index) =>
        JsonConvert.DeserializeObject<Manifest>(Index(directory)).Entries.Select(JsonConvert.SerializeObject)
            .Contains(JsonConvert.SerializeObject(fixture.Entries[index]));

    private static string Index(string directory) => File.ReadAllText(Path.Combine(directory, "manifest.json"));

    private static string Names(IEnumerable<SteamGuardAccount> accounts) =>
        string.Join(",", accounts.Select(account => account.AccountName.Split('-').Last()));

    private static SteamGuardAccount Account(int index) => new SteamGuardAccount
    {
        AccountName = "fictitious-missing-" + index,
        SharedSecret = Convert.ToBase64String(Enumerable.Repeat((byte)(100 + index), 20).ToArray()),
        IdentitySecret = Convert.ToBase64String(Enumerable.Repeat((byte)(110 + index), 20).ToArray()),
        Session = new SessionData { SteamID = 76561198000004000UL + (ulong)index }
    };

    private static void Throws(Action action, string label)
    {
        try { action(); }
        catch (InvalidOperationException) { Check(true, label); return; }
        throw new InvalidOperationException(label);
    }

    private static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException(label);
        checks++;
        Console.WriteLine("OK: " + label);
    }

    private sealed record Fixture(string Directory, string Index, List<Manifest.ManifestEntry> Entries)
    {
        internal string Path(int index) => System.IO.Path.Combine(Directory, Entries[index].Filename);
    }
}
