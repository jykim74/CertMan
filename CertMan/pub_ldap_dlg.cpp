/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include "mainwindow.h"
#include "man_applet.h"
#include "pub_ldap_dlg.h"
#include "db_mgr.h"
#include "js_pki.h"
#include "js_ldap.h"
#include "js_pki_tools.h"
#include "settings_mgr.h"
#include "commons.h"

static QStringList sTypeList = { "Certificate", "CRL" };

const char *kPubLDAP = "PubLDAP";

static QStringList sCertAttributeList = {
    "caCertificate", "signCertificate", "userCertificate"
};

const QString kHost = "Host";
const QString kPort = "Port";
const QString kBindDN = "BindDN";

static QStringList sCRLAttributeList = {
    "certificateRevocationList", "authorityRevocationList"
};

PubLDAPDlg::PubLDAPDlg(QWidget *parent) :
    QDialog(parent)
{
    setupUi(this);

    initUI();

    data_type_ = -1;
    data_num_ = -1;

    connect( mTypeCombo, SIGNAL(currentIndexChanged(int)), this, SLOT(dataTypeChanged(int)));

#if defined(Q_OS_MAC)
    layout()->setSpacing(5);
#endif
    resize(minimumSizeHint().width(), minimumSizeHint().height());
}

PubLDAPDlg::~PubLDAPDlg()
{

}

void PubLDAPDlg::showEvent(QShowEvent *event)
{
    initialize();
}

void PubLDAPDlg::accept()
{
    int ret = 0;
    int nType = -1;
    DBMgr* dbMgr = manApplet->dbMgr();

    BIN binData = {0,0};
    LDAP *pLD = NULL;

    if( dbMgr == NULL ) return;

    QString strHost = mLDAPHostText->text();
    QString strPort = mLDAPPortText->text();
    QString strBindDN = mBindDNText->text();
    QString strPasswd = mPasswordText->text();
    QString strPubDN = mPublishDNText->text();

    QString strDefault;

    if( strHost.length() < 1 )
    {
        manApplet->warningBox( tr( "Enter a Host" ), this );
        mLDAPHostText->setFocus();
        return;
    }

    if( strPort.length() < 1 ) strPort = "389";

    if( strBindDN.length() < 1 )
    {
        manApplet->warningBox( tr( "Enter a bind DN" ), this );
        mBindDNText->setFocus();
        return;
    }

    if( strPasswd.length() < 1 )
    {
        manApplet->warningBox( tr( "Enter a password" ), this );
        mPasswordText->setFocus();
        return;
    }

    if( strPubDN.length() < 1 )
    {
        manApplet->warningBox( tr( "Enter a publish DN"), this );
        mPublishDNText->setFocus();
        return;
    }

    if( data_type_ == RightType::TYPE_CERTIFICATE )
    {
        CertRec cert;
        dbMgr->getCertRec( data_num_, cert );
        JS_BIN_decodeHex( cert.getCert().toStdString().c_str(), &binData );
    }
    else if( data_type_ == RightType::TYPE_CRL )
    {
        CRLRec crl;
        dbMgr->getCRLRec( data_num_, crl );
        JS_BIN_decodeHex( crl.getCRL().toStdString().c_str(), &binData );
    }
    else
    {
        return;
    }

    if( mSetToDefaultCheck->isChecked() == true )
    {
        strDefault = QString ( "%1$%2#%3$%4#%5$%6" )
                         .arg( kHost ).arg( strHost )
                         .arg( kPort ).arg( strPort )
                         .arg( kBindDN ).arg( strBindDN );
    }

    setDefault( strDefault );

    nType = JS_LDAP_getType( mAttributeCombo->currentText().toStdString().c_str() );
    pLD = JS_LDAP_init( mLDAPHostText->text().toStdString().c_str(), mLDAPPortText->text().toInt());

    ret = JS_LDAP_bind( pLD, mBindDNText->text().toStdString().c_str(), mPasswordText->text().toStdString().c_str() );
    if( ret != 0 )
    {
        manApplet->warningBox( tr( "LDAP bind failed: %1").arg( JERR(ret) ), this);
        goto end;
    }

    ret = JS_LDAP_createParentAll( pLD, strPubDN.toUtf8().toStdString().c_str() );
    if( ret != 0 )
    {
        manApplet->warningBox( tr( "failed to create all parent entries: %1").arg( JERR(ret) ), this );
        goto end;
    }

    ret = JS_LDAP_publishData( pLD, strPubDN.toUtf8().toStdString().c_str(), nType, &binData );
    if( ret != 0 )
    {
        manApplet->warningBox( tr( "LDAP Publish failed: %1" ).arg( JERR(ret) ), this );
        goto end;
    }

    manApplet->messageBox( tr( "Published to LDAP successfully"), this );

 end :
    JS_BIN_reset( &binData );
    if( pLD ) JS_LDAP_close( pLD );
    if( ret == 0 ) QDialog::accept();
}

void PubLDAPDlg::initUI()
{
    mTypeCombo->addItems(sTypeList);
    mAttributeCombo->addItems(sCertAttributeList);

    QString strHost = manApplet->settingsMgr()->LDAPHost();
    QString strPort = QString("%1").arg( manApplet->settingsMgr()->LDAPPort() );

    mLDAPHostText->setPlaceholderText( tr( "LDAP Server hostname or IP address" ) );
    mLDAPPortText->setPlaceholderText( tr( "Num" ));

    mBindDNText->setPlaceholderText( tr("Distinguished Name") );
    mPublishDNText->setPlaceholderText( tr("Distinguished Name") );

/*
    mLDAPHostText->setText( strHost );
    mLDAPPortText->setText( strPort );
    mBindDNText->setText( "cn=Manager,c=kr" );
*/

    QString strDefault = getDefault();

    if( strDefault.length() > 0 )
    {
        mSetToDefaultCheck->setChecked( true );
        QStringList valList = strDefault.split( "#" );

        for( int i = 0; i < valList.size(); i++ )
        {
            QString strPart = valList.at(i);
            QString strName;
            QString strValue;

            QStringList nameVal = strPart.split( "$" );
            if( nameVal.size() < 2 ) continue;

            strName = nameVal.at(0);
            strValue = nameVal.at(1);

            if( strName == kHost )
                mLDAPHostText->setText( strValue );
            else if( strName == kPort )
                mLDAPPortText->setText( strValue );
            else if( strName == kBindDN )
                mBindDNText->setText( strValue );
        }
    }

    if( mLDAPHostText->text().length() < 1 )
        mLDAPHostText->setText( "localhost" );

    if( mLDAPPortText->text().length() < 1 )
        mLDAPPortText->setText( "389" );
}

void PubLDAPDlg::initialize()
{
    DBMgr* dbMgr = manApplet->dbMgr();
    if( dbMgr == NULL ) return;

    if( data_type_ == RightType::TYPE_CERTIFICATE )
    {
        CertRec cert;
        char *pPureDN = NULL;
        dbMgr->getCertRec( data_num_, cert );

        QString strInfo = QString( "DN: %1\nSignAlgorithm: %2\n")
                .arg( cert.getSubjectDN() )
                .arg( cert.getSignAlg() );


        mInfoText->setText( strInfo );

        JS_PKI_getPureDN( cert.getSubjectDN().toStdString().c_str(), &pPureDN );
        mPublishDNText->setText( pPureDN );
        if( pPureDN ) JS_free( pPureDN );

        mTypeCombo->setCurrentText( "Certificate" );
    }
    else if( data_type_ == RightType::TYPE_CRL )
    {
        CRLRec crl;
        QString strURL;

        dbMgr->getCRLRec( data_num_, crl );

        QString strInfo = QString( "Num: %1\nSignAlgorithm: %2")
                .arg( crl.getNum() )
                .arg( crl.getSignAlg() );

        mInfoText->setText( strInfo );

        strURL = crl.getCRLDP();
        if( strURL.startsWith( "ldap", Qt::CaseInsensitive) == true )
        {
            QUrl url = strURL;
            QString strPath = url.path().remove( "/" );
            mPublishDNText->setText( strPath );
        }

        mTypeCombo->setCurrentText( "CRL" );
    }
    else
    {
        manApplet->warningBox(tr("Invalid data type"), this );
    }
}

void PubLDAPDlg::setDataType( int data_type )
{
    data_type_ = data_type;
}
void PubLDAPDlg::setDataNum( int data_num )
{
    data_num_ = data_num;
}

void PubLDAPDlg::setPublishDN( const QString strDN )
{
    mPublishDNText->setText( strDN );
}

void PubLDAPDlg::dataTypeChanged(int index)
{
    mAttributeCombo->clear();

    if( index == 0 )
        mAttributeCombo->addItems( sCertAttributeList );
    else {
        mAttributeCombo->addItems( sCRLAttributeList );
    }
}

QString PubLDAPDlg::getDefault()
{
    QString strDefault;
    QSettings set;

    set.beginGroup( kEnvTempGroup );
    strDefault = set.value( kPubLDAP ).toString();
    set.endGroup();

    return strDefault;
}

void PubLDAPDlg::setDefault( const QString& strDefault )
{
    QSettings set;
    set.beginGroup( kEnvTempGroup );
    set.setValue( kPubLDAP, strDefault );
    set.endGroup();
}
