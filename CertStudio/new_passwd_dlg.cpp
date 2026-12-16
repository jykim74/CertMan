#include "new_passwd_dlg.h"
#include "commons.h"
#include "man_applet.h"

NewPasswdDlg::NewPasswdDlg(QWidget *parent)
    : QDialog(parent)
{
    setupUi(this);

    connect( mOKBtn, SIGNAL(clicked()), this, SLOT(clickOK()));
    connect( mCancelBtn, SIGNAL(clicked()), this, SLOT(close()));

    mPasswdText->setFocus();
    mOKBtn->setDefault(true);

#if defined(Q_OS_MAC)
    layout()->setSpacing(5);
#endif
    resize(minimumSizeHint().width(), minimumSizeHint().height());
}

NewPasswdDlg::~NewPasswdDlg()
{

}

void NewPasswdDlg::setTitle( const QString strTitle )
{
    mTitleLabel->setText( strTitle );
}

void NewPasswdDlg::clickOK()
{
    QString strPasswd = mPasswdText->text();
    QString strConfirm = mConfirmText->text();

    if( strPasswd.length() < 1 )
    {
        manApplet->warningBox( tr("Enter a password" ), this );
        return;
    }

    if( strConfirm.length() < 1 )
    {
        manApplet->warningBox( tr("Please confirm your password" ), this );
        return;
    }

    if( strPasswd != strConfirm )
    {
        manApplet->warningBox( tr( "Passwords do not match"), this );
        return;
    }

    QDialog::accept();
}
