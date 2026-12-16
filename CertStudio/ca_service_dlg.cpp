#include <QLayout>
#include <QSettings>

#include "js_gen.h"
#include "js_pki.h"
#include "js_tsp.h"

#include "ca_service_dlg.h"

#include "man_applet.h"
#include "ca_man_dlg.h"
#include "db_mgr.h"
#include "cert_info_dlg.h"
#include "profile_man_dlg.h"
#include "view_cert_profile_dlg.h"
#include "commons.h"

const QString kCADefault = "CADefault";

CAServiceDlg::CAServiceDlg(QWidget *parent)
    : QDialog(parent)
{
    setupUi(this);
    ca_srv_ = nullptr;

    initUI();

    connect( mCloseBtn, SIGNAL(clicked()), this, SLOT(close()));
    connect( mStartBtn, SIGNAL(clicked()), this, SLOT(clickStart()));
    connect( mStopBtn, SIGNAL(clicked()), this, SLOT(clickStop()));

    connect( mLogClearBtn, SIGNAL(clicked()), this, SLOT(clickLogClear()));
    connect( mSelectBtn, SIGNAL(clicked()), this, SLOT(clickSelect()));
    connect( mViewBtn, SIGNAL(clicked()), this, SLOT(clickView()));
    connect( mNumText, SIGNAL(textChanged(QString)), this, SLOT(changeNum()));

    connect( mProfileSelectBtn, SIGNAL(clicked()), this, SLOT(clickProfileSelect()));
    connect( mProfileViewBtn, SIGNAL(clicked()), this, SLOT(clickProfileView()));
    connect( mProfileNumText, SIGNAL(textChanged(QString)), this, SLOT(changeProfileNum()));

    connect( mTLSSelectBtn, SIGNAL(clicked()), this, SLOT(clickTLSSelect()));
    connect( mTLSViewBtn, SIGNAL(clicked()), this, SLOT(clickTLSView()));
    connect( mTLSNumText, SIGNAL(textChanged(QString)), this, SLOT(changeTLSNum()));

#if defined(Q_OS_MAC)
    layout()->setSpacing(5);
#endif
    resize(minimumSizeHint().width(), minimumSizeHint().height());

    initialize();
}

CAServiceDlg::~CAServiceDlg()
{
    if( ca_srv_ ) delete ca_srv_;
}

void CAServiceDlg::initUI()
{
    mPortText->setText( QString("%1").arg( JS_CMP_PORT ));
    mPINText->setText( manApplet->settingsMgr()->PKCS11Pin() );
    mPINLabel->setEnabled( false );
    mPINText->setEnabled( false );
}

void CAServiceDlg::initialize()
{
    QString strDefault = getDefault();
    QStringList listDefault;

    if( strDefault.length() > 4 ) listDefault = strDefault.split(":");
    /* Port:TLS:ProfileNum:CANum:TLSNum */

    if( listDefault.size() >= 5 )
    {
        int nPort = listDefault.at(0).toInt();
        bool bTLS = listDefault.at(1).toInt();
        int nProfileNum = listDefault.at(2).toInt();
        int nCANum = listDefault.at(3).toInt();
        int nTLSNum = listDefault.at(4).toInt();

        if( nPort > 0 ) mPortText->setText( QString("%1").arg(nPort));
        mTLSGroup->setChecked( bTLS );
        if( nProfileNum > 0 ) mProfileNumText->setText( QString("%1").arg( nProfileNum ));
        if( nCANum > 0 ) mNumText->setText( QString("%1").arg( nCANum ));
        if( nTLSNum > 0 ) mTLSNumText->setText( QString("%1").arg( nTLSNum ));

        mSetDefaultCheck->setChecked( true );
    }
}

QString CAServiceDlg::getDefault()
{
    QSettings settings;
    QString strDefault;

    settings.beginGroup( kSettingMan );
    strDefault = settings.value( kCADefault ).toString();
    settings.endGroup();

    return strDefault;
}

void CAServiceDlg::setDefault( const QString strDefault )
{
    QSettings settings;
    settings.beginGroup( kSettingMan );
    settings.setValue( kCADefault, strDefault );
    settings.endGroup();
}

void CAServiceDlg::clickStart()
{
    int ret = 0;
    BIN binCert = {0,0};
    BIN binPriKey = {0,0};
    BIN binTLSCert = {0,0};
    BIN binTLSPriKey = {0,0};

    DBMgr* dbMgr = manApplet->dbMgr();
    if( dbMgr == NULL ) return;
    QString strPort = mPortText->text();

    bool bP11 = false;
    int nPort = -1;

    if( ca_srv_ != nullptr )
    {
        manApplet->warningBox( tr("The server has already started."), this );
        return;
    }

    if( strPort.length() < 1 )
    {
        manApplet->warningBox( tr( "Enter a port" ), this );
        mPortText->setFocus();

        return;
    }

    CertRec certRec;
    KeyPairRec keyPair;

    int nNum = mNumText->text().toInt();
    int nProfileNum = mProfileNumText->text().toInt();
    int nTLSNum = -1;

    if( nProfileNum <= 0 )
    {
        manApplet->warningBox( tr( "Select a profile" ), this );
        return;
    }

    ret = dbMgr->getCertRec( nNum, certRec );
    if( ret != 0 )
    {
        manApplet->warningBox( tr("failed to get CA certificate" ), this );
        return;
    }

    ret = dbMgr->getKeyPairRec( certRec.getKeyNum(), keyPair );
    if( ret != 0 )
    {
        manApplet->warningBox( tr("failed to get CA private key" ), this );
        return;
    }

    bP11 = isPKCS11Private( keyPair.getAlg() );

    if( ca_srv_ ) delete ca_srv_;

    JS_BIN_decodeHex( certRec.getCert().toStdString().c_str(), &binCert );
    manApplet->getPriKey( keyPair.getPrivateKey(), &binPriKey );

    if( mTLSGroup->isChecked() == true )
    {
        nTLSNum = mTLSNumText->text().toInt();

        int ret = dbMgr->getCertRec( nTLSNum, certRec );
        if( ret != 0 )
        {
            manApplet->warningBox( tr("failed to get TLS certificate" ), this );
            goto end;
        }

        ret = dbMgr->getKeyPairRec( certRec.getKeyNum(), keyPair );
        if( ret != 0 )
        {
            manApplet->warningBox( tr("failed to get TLS private key" ), this );
            goto end;
        }

        if( isPKCS11Private( keyPair.getAlg() ) == true )
        {
            manApplet->warningBox( tr("TLS does not support PKCS11"), this );
            goto end;
        }

        JS_BIN_decodeHex( certRec.getCert().toStdString().c_str(), &binTLSCert );
        manApplet->getPriKey( keyPair.getPrivateKey(), &binTLSPriKey );
    }

    ca_srv_ = new CAServer;
    nPort = strPort.toInt();
    ca_srv_->setLogEdit( mLogText );
    ca_srv_->setCACert( &binCert );
    ca_srv_->setCANum( nNum );
    ca_srv_->setProfileNum( nProfileNum );
    ca_srv_->setCAPriKey( &binPriKey, bP11 );
    ca_srv_->setPIN( mPINText->text() );

    if( mTLSGroup->isChecked() == true )
    {
        ca_srv_->setTLS( &binTLSCert, &binTLSPriKey );
    }

    ret = ca_srv_->startServer( nPort );
    if( ret != JSR_OK )
    {
        manApplet->warningBox( tr( "failed to start server: %1").arg(ret), this );
        delete ca_srv_;
        ca_srv_ = nullptr;
        goto end;
    }

    mStartBtn->setStyleSheet( kColorBackGreen );

    if( mSetDefaultCheck->isChecked() == true )
    {
        /* Port:TLS:ProfileNum:CANum:TLSNum */
        QString strDefault = QString( "%1:%2:%3:%4:%5" )
                                 .arg( nPort )
                                 .arg( mTLSGroup->isChecked() )
                                 .arg( nProfileNum )
                                 .arg(nNum)
                                 .arg( nTLSNum );

        setDefault( strDefault );
    }
    else
    {
        setDefault( "" );
    }

end :
    JS_BIN_reset( &binCert );
    JS_BIN_reset( &binPriKey );
    JS_BIN_reset( &binTLSCert );
    JS_BIN_reset( &binTLSPriKey );
}

void CAServiceDlg::clickStop()
{
    mStartBtn->setStyleSheet( "" );
    if( ca_srv_ == nullptr ) return;

    ca_srv_->deleteLater();
    ca_srv_ = nullptr;
}

void CAServiceDlg::clickLogClear()
{
    mLogText->clear();
}

void CAServiceDlg::clickSelect()
{
    CAManDlg caMan;
    caMan.setTitle( tr( "Select CA certificate" ));
    caMan.setMode( CAManModeSelectCACert );
//    caMan.mSignerCheck->setChecked(true);

    if( caMan.exec() == QDialog::Accepted )
    {
        mNumText->setText(QString("%1").arg( caMan.getNum() ));
    }
}

void CAServiceDlg::clickView()
{
    int num = mNumText->text().toInt();
    CertRec cert;
    int ret = manApplet->dbMgr()->getCertRec( num, cert );
    if( ret != 0 ) return;

    CertInfoDlg certInfo;
    certInfo.setCertNum( num );
    certInfo.exec();
}

void CAServiceDlg::changeNum()
{
    DBMgr* dbMgr = manApplet->dbMgr();
    if( dbMgr == NULL ) return;

    int nNum = mNumText->text().toInt();

    CertRec certRec;
    KeyPairRec keyPair;

    int ret = dbMgr->getCertRec( nNum, certRec );
    if( ret != 0 )
    {
        mNumText->clear();
        return;
    }

    mNameText->setText( certRec.getSubjectDN() );
    dbMgr->getKeyPairRec( certRec.getKeyNum(), keyPair );
    mInfoText->setText( keyPair.getDesc() );

    bool bVal = isPKCS11Private( keyPair.getAlg() );
    mPINLabel->setEnabled( bVal );
    mPINText->setEnabled( bVal );
}

void CAServiceDlg::clickProfileSelect()
{
    ProfileManDlg profileMan;
    profileMan.setTitle( tr( "Select a profile" ));
    profileMan.setMode( ProfileManModeSelectCertProfile );

    if( profileMan.exec() == QDialog::Accepted )
    {
        mProfileNumText->setText( QString("%1").arg( profileMan.getNum() ));
    }
}

void CAServiceDlg::clickProfileView()
{
    QString strNum = mProfileNumText->text();
    if( strNum.length() < 1 )
    {
        manApplet->warningBox( tr("No profile selected"), this );
        return;
    }

    ViewCertProfileDlg certProfile;
    certProfile.setProfile( strNum.toInt() );
    certProfile.exec();
}

void CAServiceDlg::changeProfileNum()
{
    int nNum = mProfileNumText->text().toInt();
    CertProfileRec profile;
    int ret = manApplet->dbMgr()->getCertProfileRec( nNum, profile );
    if( ret != 0 )
    {
        mProfileNumText->clear();
        return;
    }

    mProfileNameText->setText( profile.getName() );
}

void CAServiceDlg::clickTLSSelect()
{
    CAManDlg caMan;
    caMan.setTitle( tr( "Select TLS Server certificate" ));
    caMan.setMode( CAManModeSelectCACert );
    caMan.mSignerCheck->setChecked(true);

    if( caMan.exec() == QDialog::Accepted )
    {
        mTLSNumText->setText(QString("%1").arg( caMan.getNum() ));
    }
}

void CAServiceDlg::clickTLSView()
{
    int num = mTLSNumText->text().toInt();
    CertRec cert;
    int ret = manApplet->dbMgr()->getCertRec( num, cert );
    if( ret != 0 ) return;

    CertInfoDlg certInfo;
    certInfo.setCertNum( num );
    certInfo.exec();
}

void CAServiceDlg::changeTLSNum()
{
    DBMgr* dbMgr = manApplet->dbMgr();
    if( dbMgr == NULL ) return;

    int nNum = mTLSNumText->text().toInt();

    CertRec certRec;
    KeyPairRec keyPair;

    int ret = dbMgr->getCertRec( nNum, certRec );
    if( ret != 0 )
    {
        mTLSNumText->clear();
        return;
    }

    mTLSNameText->setText( certRec.getSubjectDN() );

    dbMgr->getKeyPairRec( certRec.getKeyNum(), keyPair );

    mTLSInfoText->setText( keyPair.getDesc() );
}
