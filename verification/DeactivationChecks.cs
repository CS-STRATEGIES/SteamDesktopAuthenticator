using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Newtonsoft.Json;
using SteamAuth;
using Steam_Desktop_Authenticator;

// B39-01 : la reponse de Steam arrive apres un changement de selection.
internal static class DeactivationChecks
{
    private static int checks;

    internal static int Run()
    {
        var root = Path.Combine(Path.GetTempPath(), "sda-deactivation-checks-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var context = SynchronizationContext.Current;
        try
        {
            SelectionChanged(Path.Combine(root, "during-request"), beforeAnswer: true, success: true);
            SelectionChanged(Path.Combine(root, "during-confirmation"), beforeAnswer: false, success: true);
            SelectionChanged(Path.Combine(root, "refused"), beforeAnswer: true, success: false);
            return checks;
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(context);
            // Exclusivement le dossier aleatoire de comptes fictifs cree ci-dessus.
            Directory.Delete(root, true);
        }
    }

    private static void SelectionChanged(string directory, bool beforeAnswer, bool success)
    {
        var label = (beforeAnswer ? "pendant la requete" : "pendant la confirmation") + (success ? "" : ", refus de Steam");
        Directory.CreateDirectory(directory);
        var accounts = Enumerable.Range(0, 2).Select(Account).ToArray();
        foreach (var account in accounts)
            File.WriteAllText(MaFile(directory, account), JsonConvert.SerializeObject(account));
        File.WriteAllText(Path.Combine(directory, "manifest.json"), JsonConvert.SerializeObject(new Manifest
        {
            FirstRun = false,
            Entries = accounts.Select(account => new Manifest.ManifestEntry
                { SteamID = account.Session.SteamID, Filename = Path.GetFileName(MaFile(directory, account)) }).ToList()
        }));
        var otherBytes = File.ReadAllBytes(MaFile(directory, accounts[1]));

        // La fenetre n'est jamais affichee et aucun message Windows n'est traite :
        // ses minuteries ne peuvent donc pas contacter Steam.
        using var form = new MainForm();
        SynchronizationContext.SetSynchronizationContext(null);
        Field("manifest").SetValue(form, Manifest.LoadFromDirectory(directory));
        typeof(MainForm).GetMethod("loadAccountsList", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(form, null);
        var list = (ListBox)Field("listAccounts").GetValue(form);
        void Select(int index) => list.SelectedItem = accounts[index].AccountName;
        ulong Current() => ((SteamGuardAccount)Field("currentAccount").GetValue(form)).Session.SteamID;

        Select(0);
        Check(Current() == accounts[0].Session.SteamID, "Compte A selectionne avant sa desactivation (" + label + ")");
        var answer = new TaskCompletionSource<bool>();
        bool confirmed = false;
        var operation = form.DeactivateAndRemoveAsync((SteamGuardAccount)Field("currentAccount").GetValue(form), () => answer.Task, () =>
        {
            confirmed = true;
            if (!beforeAnswer) Select(1);
        });
        if (beforeAnswer) Select(1);
        Check(!operation.IsCompleted && Current() == accounts[beforeAnswer ? 1 : 0].Session.SteamID,
            "Selection modifiable tant que Steam n'a pas repondu (" + label + ")");
        answer.SetResult(success);
        Check(operation.IsCompletedSuccessfully && operation.Result == success && confirmed == success,
            "Resultat de Steam transmis (" + label + ")");

        var remaining = Manifest.LoadFromDirectory(directory).Entries.Select(entry => entry.SteamID).ToArray();
        Check(File.Exists(MaFile(directory, accounts[1])) &&
            File.ReadAllBytes(MaFile(directory, accounts[1])).SequenceEqual(otherBytes) &&
            remaining.Contains(accounts[1].Session.SteamID), "Compte B et son maFile intacts (" + label + ")");
        Check(File.Exists(MaFile(directory, accounts[0])) == !success &&
            remaining.Contains(accounts[0].Session.SteamID) == !success,
            (success ? "Seul le compte A desactive est retire (" : "Compte A conserve (") + label + ")");
    }

    private static string MaFile(string directory, SteamGuardAccount account) =>
        Path.Combine(directory, account.Session.SteamID + ".maFile");

    private static FieldInfo Field(string name) =>
        typeof(MainForm).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!;

    private static SteamGuardAccount Account(int index) => new SteamGuardAccount
    {
        AccountName = "fictitious-deactivation-" + index,
        SharedSecret = Convert.ToBase64String(Enumerable.Repeat((byte)(60 + index), 20).ToArray()),
        IdentitySecret = Convert.ToBase64String(Enumerable.Repeat((byte)(70 + index), 20).ToArray()),
        Session = new SessionData { SteamID = 76561198000002000UL + (ulong)index }
    };

    private static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException(label);
        checks++;
        Console.WriteLine("OK: " + label);
    }
}
