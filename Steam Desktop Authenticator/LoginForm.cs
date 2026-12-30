using System;
using System.Threading.Tasks;
using System.Threading;
using System.Windows.Forms;
using SteamAuth;
using SteamKit2;
using SteamKit2.Authentication;
using SteamKit2.Internal;

namespace Steam_Desktop_Authenticator
{
    public partial class LoginForm : Form
    {
        public SteamGuardAccount account;
        public LoginType LoginReason;
        public SessionData Session;
        private CancellationTokenSource loginCancellation;

        public LoginForm(LoginType loginReason = LoginType.Initial, SteamGuardAccount account = null)
        {
            InitializeComponent();
            this.LoginReason = loginReason;
            this.account = account;
            FormClosed += (_, _) => loginCancellation?.Cancel();

            try
            {
                if (this.LoginReason == LoginType.Refresh || this.LoginReason == LoginType.Import)
                {
                    txtUsername.Text = account.AccountName;
                    txtUsername.Enabled = false;
                }

                if (this.LoginReason == LoginType.Refresh)
                {
                    labelLoginExplanation.Text = "Your Steam credentials have expired. For trade and market confirmations to work properly, please login again.";
                }
                else if (this.LoginReason == LoginType.Import)
                {
                    labelLoginExplanation.Text = "Please login to your Steam account import it.";
                }
                else if (this.LoginReason == LoginType.Transfer)
                {
                    labelLoginExplanation.Text = "Sign in with your current phone's Steam Guard code. Keep its authenticator enabled.";
                }
            }
            catch (Exception)
            {
                MessageBox.Show("Failed to find your account. Try closing and re-opening SDA.", "Login Failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
                this.Close();
            }
        }

        public void SetUsername(string username)
        {
            txtUsername.Text = username;
        }

        public string FilterPhoneNumber(string phoneNumber)
        {
            return phoneNumber.Replace("-", "").Replace("(", "").Replace(")", "");
        }

        public bool PhoneNumberOkay(string phoneNumber)
        {
            if (phoneNumber == null || phoneNumber.Length == 0) return false;
            if (phoneNumber[0] != '+') return false;
            return true;
        }

        private void ResetLoginButton()
        {
            btnSteamLogin.Enabled = true;
            btnSteamLogin.Text = "Login";
        }

        private async void btnSteamLogin_Click(object sender, EventArgs e)
        {
            // Disable button while we login
            btnSteamLogin.Enabled = false;
            btnSteamLogin.Text = "Logging in...";

            SessionData sessionData;
            try
            {
                sessionData = await AuthenticateAsync();
            }
            catch (OperationCanceledException)
            {
                if (!IsDisposed) Close();
                return;
            }
            catch (Exception)
            {
                if (!IsDisposed)
                {
                    MessageBox.Show("Steam login failed or timed out. Check your credentials, current Steam Guard code and connection.", "Steam Login Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    Close();
                }
                return;
            }
            if (IsDisposed) return;

            //Login succeeded
            this.Session = sessionData;

            // If we're only logging in for an account import, stop here
            if (LoginReason == LoginType.Import || LoginReason == LoginType.Transfer)
            {
                this.Close();
                return;
            }

            // If we're only logging in for a session refresh then save it and exit
            if (LoginReason == LoginType.Refresh)
            {
                Manifest man = Manifest.GetManifest();
                var previousSession = account.Session;
                var previouslyEnrolled = account.FullyEnrolled;
                account.FullyEnrolled = true;
                account.Session = sessionData;
                if (!HandleManifest(man, true))
                {
                    account.Session = previousSession;
                    account.FullyEnrolled = previouslyEnrolled;
                    Session = null;
                }
                this.Close();
                return;
            }

            // Show a dialog to make sure they really want to add their authenticator
            var result = MessageBox.Show("Steam account login succeeded. Press OK to continue adding SDA as your authenticator.", "Steam Login", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
            if (result == DialogResult.Cancel)
            {
                MessageBox.Show("Adding authenticator aborted.", "Steam Login", MessageBoxButtons.OK, MessageBoxIcon.Error);
                ResetLoginButton();
                return;
            }

            // Verifier avant toute demande a Steam : sans fichier present, le mot de
            // passe des comptes encore references ne pourrait pas etre controle.
            if (Manifest.GetManifest().CannotVerifyPasskey())
            {
                MessageBox.Show("SDA cannot verify your encryption passkey because the account files listed in maFiles\\manifest.json are missing. Restore them before adding an account.\n\nIf they are permanently lost, close SDA and move the whole maFiles folder elsewhere to start again. No authenticator was added.", "Steam Login", MessageBoxButtons.OK, MessageBoxIcon.Error);
                this.Close();
                return;
            }

            // Begin linking mobile authenticator
            AuthenticatorLinker linker = new AuthenticatorLinker(sessionData);

            AuthenticatorLinker.LinkResult linkResponse;
            try
            {
                // SteamAuth verifies the phone separately before adding the authenticator.
                if (!await EnsurePhoneLinkedAsync(linker))
                {
                    ResetLoginButton();
                    return;
                }
                linkResponse = await linker.AddAuthenticator();
            }
            catch (Exception)
            {
                MessageBox.Show("Unable to verify your phone or add your authenticator. Please check your connection and try again.", "Steam Login", MessageBoxButtons.OK, MessageBoxIcon.Error);
                ResetLoginButton();
                return;
            }

            if (linkResponse != AuthenticatorLinker.LinkResult.AwaitingFinalization)
            {
                string message = linkResponse == AuthenticatorLinker.LinkResult.AuthenticatorPresent
                    ? "This account already has an authenticator linked. SDA cannot import its secrets by logging in."
                    : "Unable to add your authenticator. Check that your phone number is verified in Steam and try again.";
                MessageBox.Show(message, "Steam Login", MessageBoxButtons.OK, MessageBoxIcon.Error);
                ResetLoginButton();
                return;
            }

            Manifest manifest = Manifest.GetManifest();
            string passKey = null;
            if (manifest.Entries.Count == 0)
            {
                passKey = manifest.PromptSetupPassKey("Please enter an encryption passkey. Leave blank or hit cancel to not encrypt (VERY INSECURE).");
            }
            else if (manifest.Entries.Count > 0 && manifest.Encrypted)
            {
                bool passKeyValid = false;
                while (!passKeyValid)
                {
                    InputForm passKeyForm = new InputForm("Please enter your current encryption passkey.");
                    passKeyForm.ShowDialog();
                    if (!passKeyForm.Canceled)
                    {
                        passKey = passKeyForm.txtBox.Text;
                        passKeyValid = manifest.VerifyPasskey(passKey);
                        if (!passKeyValid)
                        {
                            MessageBox.Show("That passkey is invalid. Please enter the same passkey you used for your other accounts.");
                        }
                    }
                    else
                    {
                        this.Close();
                        return;
                    }
                }
            }

            //Save the file immediately; losing this would be bad.
            if (!manifest.SaveAccount(linker.LinkedAccount, passKey != null, passKey))
            {
                // SaveAccount a refuse la transaction. Conserver toute entree anterieure.
                MessageBox.Show("Unable to save mobile authenticator file. The mobile authenticator has not been linked.");
                this.Close();
                return;
            }

            MessageBox.Show("The Mobile Authenticator has not yet been linked. Before finalizing the authenticator, please write down your revocation code: " + linker.LinkedAccount.RevocationCode);

            AuthenticatorLinker.FinalizeResult finalizeResponse = AuthenticatorLinker.FinalizeResult.GeneralFailure;
            while (finalizeResponse != AuthenticatorLinker.FinalizeResult.Success)
            {
                InputForm smsCodeForm = new InputForm("Please input the SMS code sent to your phone.");
                smsCodeForm.ShowDialog();
                if (smsCodeForm.Canceled)
                {
                    manifest.RemoveAccount(linker.LinkedAccount);
                    this.Close();
                    return;
                }

                InputForm confirmRevocationCode = new InputForm("Please enter your revocation code to ensure you've saved it.");
                confirmRevocationCode.ShowDialog();
                if (confirmRevocationCode.txtBox.Text.ToUpper() != linker.LinkedAccount.RevocationCode)
                {
                    MessageBox.Show("Revocation code incorrect; the authenticator has not been linked.");
                    manifest.RemoveAccount(linker.LinkedAccount);
                    this.Close();
                    return;
                }

                string smsCode = smsCodeForm.txtBox.Text;
                finalizeResponse = await linker.FinalizeAddAuthenticator(smsCode);

                switch (finalizeResponse)
                {
                    case AuthenticatorLinker.FinalizeResult.BadSMSCode:
                        continue;

                    case AuthenticatorLinker.FinalizeResult.UnableToGenerateCorrectCodes:
                        MessageBox.Show("Unable to generate the proper codes to finalize this authenticator. The authenticator should not have been linked. In the off-chance it was, please write down your revocation code, as this is the last chance to see it: " + linker.LinkedAccount.RevocationCode);
                        manifest.RemoveAccount(linker.LinkedAccount);
                        this.Close();
                        return;

                    case AuthenticatorLinker.FinalizeResult.GeneralFailure:
                        MessageBox.Show("Unable to finalize this authenticator. The authenticator should not have been linked. In the off-chance it was, please write down your revocation code, as this is the last chance to see it: " + linker.LinkedAccount.RevocationCode);
                        manifest.RemoveAccount(linker.LinkedAccount);
                        this.Close();
                        return;
                }
            }

            //Linked, finally. Re-save with FullyEnrolled property.
            if (!manifest.SaveAccount(linker.LinkedAccount, passKey != null, passKey))
            {
                MessageBox.Show("Steam linked the authenticator, but SDA could not save its final state. Keep your account files and recovery code. Do not add or remove the authenticator again.", "Steam Login", MessageBoxButtons.OK, MessageBoxIcon.Error);
                this.Close();
                return;
            }
            MessageBox.Show("Mobile authenticator successfully linked. Please write down your revocation code: " + linker.LinkedAccount.RevocationCode);
            this.Close();
        }

        private async Task<bool> EnsurePhoneLinkedAsync(AuthenticatorLinker linker)
        {
            while (true)
            {
                switch (await linker.AddPhoneNumber())
                {
                    case AuthenticatorLinker.PhoneLinkResult.PhoneAdded:
                        // Recheck with a fresh linker: upstream does not validate the SMS response.
                        var verification = new AuthenticatorLinker(Session);
                        if (await verification.AddPhoneNumber() == AuthenticatorLinker.PhoneLinkResult.PhoneAdded)
                            return true;
                        MessageBox.Show("Your phone number is not verified. Please verify it in Steam before continuing.", "Steam Login", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return false;

                    case AuthenticatorLinker.PhoneLinkResult.MustProvidePhoneNumber:
                        using (var phoneForm = new PhoneInputForm(account))
                        {
                            phoneForm.ShowDialog(this);
                            if (phoneForm.Canceled || string.IsNullOrWhiteSpace(phoneForm.PhoneNumber))
                                return false;
                            linker.PhoneNumber = phoneForm.PhoneNumber;
                            linker.PhoneCountryCode = phoneForm.CountryCode;
                        }
                        break;

                    case AuthenticatorLinker.PhoneLinkResult.MustConfirmEmail:
                        if (MessageBox.Show("Please confirm the email sent by Steam, then click OK to continue.", "Steam Login", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK)
                            return false;
                        break;

                    case AuthenticatorLinker.PhoneLinkResult.MustConfirmSMS:
                        using (var smsForm = new InputForm("Enter the SMS code to verify your phone number:"))
                        {
                            smsForm.ShowDialog(this);
                            if (smsForm.Canceled || string.IsNullOrWhiteSpace(smsForm.txtBox.Text))
                                return false;
                            linker.PhoneSMSCode = smsForm.txtBox.Text.Trim();
                        }
                        break;

                    default:
                        MessageBox.Show("Unable to verify your phone number. Please verify it in Steam and try again.", "Steam Login", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return false;
                }
            }
        }

        private async Task<SessionData> AuthenticateAsync()
        {
            var steamClient = new SteamClient();
            loginCancellation = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            var cancellation = loginCancellation.Token;
            try
            {
                steamClient.Connect();
                var deadline = DateTime.UtcNow.AddSeconds(30);
                while (!steamClient.IsConnected)
                {
                    if (DateTime.UtcNow > deadline) throw new TimeoutException();
                    await Task.Delay(250, cancellation);
                }
                var authSession = await steamClient.Authentication.BeginAuthSessionViaCredentialsAsync(new AuthSessionDetails
                {
                    Username = txtUsername.Text,
                    Password = txtPassword.Text,
                    IsPersistentSession = false,
                    PlatformType = EAuthTokenPlatformType.k_EAuthTokenPlatformType_MobileApp,
                    ClientOSType = EOSType.Android9,
                    Authenticator = new UserFormAuthenticator(account, LoginReason == LoginType.Transfer)
                }).WaitAsync(cancellation);
                var result = await authSession.PollingWaitForResultAsync(cancellation);
                cancellation.ThrowIfCancellationRequested();
                return new SessionData
                {
                    SteamID = authSession.SteamID.ConvertToUInt64(),
                    AccessToken = result.AccessToken,
                    RefreshToken = result.RefreshToken
                };
            }
            finally
            {
                steamClient.Disconnect();
                loginCancellation.Dispose();
                loginCancellation = null;
                if (!IsDisposed) txtPassword.Clear();
            }
        }

        private bool HandleManifest(Manifest man, bool IsRefreshing = false)
        {
            string passKey = null;
            if (man.Entries.Count == 0)
            {
                passKey = man.PromptSetupPassKey("Please enter an encryption passkey. Leave blank or hit cancel to not encrypt (VERY INSECURE).");
            }
            else if (man.Entries.Count > 0 && man.Encrypted)
            {
                bool passKeyValid = false;
                while (!passKeyValid)
                {
                    InputForm passKeyForm = new InputForm("Please enter your current encryption passkey.");
                    passKeyForm.ShowDialog();
                    if (!passKeyForm.Canceled)
                    {
                        passKey = passKeyForm.txtBox.Text;
                        passKeyValid = man.VerifyPasskey(passKey);
                        if (!passKeyValid)
                        {
                            MessageBox.Show("That passkey is invalid. Please enter the same passkey you used for your other accounts.", "Steam Login", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        }
                    }
                    else
                    {
                        this.Close();
                        return false;
                    }
                }
            }

            if (!man.SaveAccount(account, passKey != null, passKey))
            {
                MessageBox.Show("SDA could not save the account. The session refresh was not saved. Keep your account files and encrypted transfer backup, check disk access, then try again.", "Steam Login", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return false;
            }
            if (IsRefreshing)
            {
                MessageBox.Show("Your session was refreshed.", "Steam Login", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            else
            {
                MessageBox.Show("Mobile authenticator successfully linked. Please write down your revocation code: " + account.RevocationCode, "Steam Login", MessageBoxButtons.OK);
            }
            this.Close();
            return true;
        }

        private void LoginForm_Load(object sender, EventArgs e)
        {
            if (account != null && account.AccountName != null)
            {
                txtUsername.Text = account.AccountName;
            }
        }

        public enum LoginType
        {
            Initial,
            Refresh,
            Import,
            Transfer
        }
    }
}
