#include <QMenu>
#include <QMenuBar>
#include <QToolBar>

#include "commons.h"
#include "mainwindow.h"
#include "man_applet.h"
#include "settings_mgr.h"

bool MainWindow::isView( int nAct )
{
    int nValue = -1;
    int nType = nAct & 0xFF000000;

    if( manApplet->isLicense() )
        nValue = manApplet->settingsMgr()->viewValue( nType );
    else
    {
        switch (nType) {
        case VIEW_FILE:
            nValue = kFileDefault;
            break;
        case VIEW_TOOL:
            nValue = kToolDefault;
            break;
        case VIEW_DATA:
            nValue = kDataDefault;
            break;
        case VIEW_SERVER:
            nValue = kServerDefault;
            break;
        case VIEW_SERVICE:
            nValue = kServiceDefault;
            break;
        case VIEW_HELP:
            nValue = kHelpDefault;
            break;
        default:
            break;
        }
    }

    if( nValue < 0 ) return false;

    if( (nValue & nAct) == nAct )
        return true;

    return false;
}

void MainWindow::setView( int nAct )
{
    int nType = nAct & 0xFF000000;

    int nValue = manApplet->settingsMgr()->getViewValue( nType );
    if( nValue < 0 ) return;

    nValue |= nAct;

    manApplet->settingsMgr()->setViewValue( nValue );
}

void MainWindow::unsetView( int nAct )
{
    int nType = nAct & 0xFF000000;

    int nValue = manApplet->settingsMgr()->getViewValue( nType );
    if( nValue < 0 ) return;

    if( nValue & nAct ) nValue -= nAct;

    nValue |= nType;

    manApplet->settingsMgr()->setViewValue( nValue );
}

void MainWindow::setModaless( QDialog* dlg )
{
    dlg->setStyleSheet( kModalessStyle );
    QString strTitle = dlg->windowTitle();
    strTitle += " [MODALESS]";
    dlg->setWindowTitle( strTitle );
}

void MainWindow::createViewActions()
{
    bool bVal = false;
    QMenu *viewMenu = menuBar()->addMenu( tr("&View" ));

    QMenu *fileMenu = viewMenu->addMenu( tr("File ToolBar") );
    viewMenu->addSeparator();

    QMenu *toolMenu = viewMenu->addMenu( tr("Tool ToolBar"));
    QMenu *dataMenu = viewMenu->addMenu( tr( "Data ToolBar" ) );
    QMenu *serverMenu = NULL;
    QMenu *serviceMenu = viewMenu->addMenu( tr( "Service ToolBar" ));

    if( manApplet->isPRO() )
    {
        serverMenu = viewMenu->addMenu( tr( "Server ToolBar" ));
    }

    QMenu *helpMenu = viewMenu->addMenu( tr( "Help ToolBar" ));

    QAction *fileNewAct = new QAction( tr( "New"), this );
    bVal = isView( ACT_FILE_NEW );
    fileNewAct->setCheckable( true );
    fileNewAct->setChecked( bVal );
    connect( fileNewAct, &QAction::triggered, this, &MainWindow::viewFileNew );
    fileMenu->addAction( fileNewAct );

    QAction *fileOpenAct = new QAction( tr( "Open" ), this );
    bVal = isView( ACT_FILE_OPEN );
    fileOpenAct->setCheckable( true );
    fileOpenAct->setChecked( bVal );
    connect( fileOpenAct, &QAction::triggered, this, &MainWindow::viewFileOpen );
    fileMenu->addAction( fileOpenAct );

    QAction *fileRemoteDBAct = new QAction( tr( "Remote Database" ), this );
    bVal = isView( ACT_FILE_REMOTE_DB );
    fileRemoteDBAct->setCheckable( true );
    fileRemoteDBAct->setChecked( bVal );
    connect( fileRemoteDBAct, &QAction::triggered, this, &MainWindow::viewFileRemoteDB );
    fileMenu->addAction( fileRemoteDBAct );

    QAction *fileLogoutAct = new QAction( tr( "Logout" ), this );
    bVal = isView( ACT_FILE_LOGOUT );
    fileLogoutAct->setCheckable( true );
    fileLogoutAct->setChecked( bVal );
    connect( fileLogoutAct, &QAction::triggered, this, &MainWindow::viewFileLogout );
    fileMenu->addAction( fileLogoutAct );

    QAction *toolNewKeyAct = new QAction( tr( "New Keypair" ), this );
    bVal = isView( ACT_TOOL_NEW_KEY );
    toolNewKeyAct->setCheckable( true );
    toolNewKeyAct->setChecked( bVal );
    connect( toolNewKeyAct, &QAction::triggered, this, &MainWindow::viewToolNewKey );
    toolMenu->addAction( toolNewKeyAct );

    QAction *toolMakeReqAct = new QAction( tr( "Make Request" ), this );
    bVal = isView( ACT_TOOL_MAKE_REQ );
    toolMakeReqAct->setCheckable( true );
    toolMakeReqAct->setChecked( bVal );
    connect( toolMakeReqAct, &QAction::triggered, this, &MainWindow::viewToolMakeReq );
    toolMenu->addAction( toolMakeReqAct );

    QAction *toolRegUserAct = new QAction( tr( "Register User" ), this );
    bVal = isView( ACT_TOOL_REG_USER );
    toolRegUserAct->setCheckable( true );
    toolRegUserAct->setChecked( bVal );
    connect( toolRegUserAct, &QAction::triggered, this, &MainWindow::viewToolRegUser );
    toolMenu->addAction( toolRegUserAct );

    if( manApplet->isPRO() == true )
    {
        QAction *toolMakeConfigAct = new QAction( tr( "Make Config" ), this );
        bVal = isView( ACT_TOOL_MAKE_CONFIG );
        toolMakeConfigAct->setCheckable( true );
        toolMakeConfigAct->setChecked( bVal );
        connect( toolMakeConfigAct, &QAction::triggered, this, &MainWindow::viewToolMakeConfig );
        toolMenu->addAction( toolMakeConfigAct );

        QAction *toolRegSignerAct = new QAction( tr( "Register Signer" ), this );
        bVal = isView( ACT_TOOL_REG_SIGNER );
        toolRegSignerAct->setCheckable( true );
        toolRegSignerAct->setChecked( bVal );
        connect( toolRegSignerAct, &QAction::triggered, this, &MainWindow::viewToolRegSigner );
        toolMenu->addAction( toolRegSignerAct );
    }

    QAction *toolMakeCertProfileAct = new QAction( tr( "Make Cert Profile" ), this );
    bVal = isView( ACT_TOOL_MAKE_CERT_PROFILE );
    toolMakeCertProfileAct->setCheckable( true );
    toolMakeCertProfileAct->setChecked( bVal );
    connect( toolMakeCertProfileAct, &QAction::triggered, this, &MainWindow::viewToolMakeCertProfile );
    toolMenu->addAction( toolMakeCertProfileAct );

    QAction *toolMakeCRLProfileAct = new QAction( tr( "Make CRL Profile" ), this );
    bVal = isView( ACT_TOOL_MAKE_CRL_PROFILE );
    toolMakeCRLProfileAct->setCheckable( true );
    toolMakeCRLProfileAct->setChecked( bVal );
    connect( toolMakeCRLProfileAct, &QAction::triggered, this, &MainWindow::viewToolMakeCRLProfile );
    toolMenu->addAction( toolMakeCRLProfileAct );

    QAction *toolMakeCertAct = new QAction( tr( "Make Certificate" ), this );
    bVal = isView( ACT_TOOL_MAKE_CERT );
    toolMakeCertAct->setCheckable( true );
    toolMakeCertAct->setChecked( bVal );
    connect( toolMakeCertAct, &QAction::triggered, this, &MainWindow::viewToolMakeCert );
    toolMenu->addAction( toolMakeCertAct );

    QAction *toolMakeCRLAct = new QAction( tr( "Make CRL" ), this );
    bVal = isView( ACT_TOOL_MAKE_CRL );
    toolMakeCRLAct->setCheckable( true );
    toolMakeCRLAct->setChecked( bVal );
    connect( toolMakeCRLAct, &QAction::triggered, this, &MainWindow::viewToolMakeCRL );
    toolMenu->addAction( toolMakeCRLAct );

    QAction *toolRevokeCertAct = new QAction( tr( "Revoke Certificate" ), this );
    bVal = isView( ACT_TOOL_REVOKE_CERT );
    toolRevokeCertAct->setCheckable( true );
    toolRevokeCertAct->setChecked( bVal );
    connect( toolRevokeCertAct, &QAction::triggered, this, &MainWindow::viewToolRevokeCert );
    toolMenu->addAction( toolRevokeCertAct );

    QAction *toolCAManAct = new QAction( tr( "CA Manager" ), this );
    bVal = isView( ACT_TOOL_CA_MAN );
    toolCAManAct->setCheckable( true );
    toolCAManAct->setChecked( bVal );
    connect( toolCAManAct, &QAction::triggered, this, &MainWindow::viewToolCAMan );
    toolMenu->addAction( toolCAManAct );

    QAction *toolProfileManAct = new QAction( tr( "Profile Manager" ), this );
    bVal = isView( ACT_TOOL_PROFILE_MAN );
    toolProfileManAct->setCheckable( true );
    toolProfileManAct->setChecked( bVal );
    connect( toolProfileManAct, &QAction::triggered, this, &MainWindow::viewToolProfileMan );
    toolMenu->addAction( toolProfileManAct );

    QAction *dataImportDataAct = new QAction( tr( "Import Data" ), this );
    bVal = isView( ACT_DATA_IMPORT_DATA );
    dataImportDataAct->setCheckable( true );
    dataImportDataAct->setChecked( bVal );
    connect( dataImportDataAct, &QAction::triggered, this, &MainWindow::viewDataImportData );
    dataMenu->addAction( dataImportDataAct );

    QAction *dataGetURIAct = new QAction( tr( "Get data from URI" ), this );
    bVal = isView( ACT_DATA_GET_URI );
    dataGetURIAct->setCheckable( true );
    dataGetURIAct->setChecked( bVal );
    connect( dataGetURIAct, &QAction::triggered, this, &MainWindow::viewDataGetURI );
    dataMenu->addAction( dataGetURIAct );

    QAction *dataPublishLDAPAct = new QAction( tr( "Publish to LDAP" ), this );
    bVal = isView( ACT_DATA_PUBLISH_LDAP );
    dataPublishLDAPAct->setCheckable( true );
    dataPublishLDAPAct->setChecked( bVal );
    connect( dataPublishLDAPAct, &QAction::triggered, this, &MainWindow::viewDataPublishLDAP );
    dataMenu->addAction( dataPublishLDAPAct );

    QAction *dataSetPasswdAct = new QAction( tr( "Set Passwd" ), this );
    bVal = isView( ACT_DATA_SET_PASSWD );
    dataSetPasswdAct->setCheckable( true );
    dataSetPasswdAct->setChecked( bVal );
    connect( dataSetPasswdAct, &QAction::triggered, this, &MainWindow::viewDataSetPasswd );
    dataMenu->addAction( dataSetPasswdAct );

    QAction *dataChangePasswdAct = new QAction( tr( "Change Passwd" ), this );
    bVal = isView( ACT_DATA_CHANGE_PASSWD );
    dataChangePasswdAct->setCheckable( true );
    dataChangePasswdAct->setChecked( bVal );
    connect( dataChangePasswdAct, &QAction::triggered, this, &MainWindow::viewDataChangePasswd );
    dataMenu->addAction( dataChangePasswdAct );

    if( manApplet->isPRO() )
    {
        QAction *dataTSPClientAct = new QAction( tr( "TSP Client" ), this );
        bVal = isView( ACT_DATA_IMPORT_DATA );
        dataTSPClientAct->setCheckable( true );
        dataTSPClientAct->setChecked( bVal );
        connect( dataTSPClientAct, &QAction::triggered, this, &MainWindow::viewDataTSPClient );
        dataMenu->addAction( dataTSPClientAct );


        QAction *serverOCSPAct = new QAction( tr( "OCSP Server" ), this );
        bVal = isView( ACT_SERVER_OCSP );
        serverOCSPAct->setCheckable( true );
        serverOCSPAct->setChecked( bVal );
        connect( serverOCSPAct, &QAction::triggered, this, &MainWindow::viewServerOCSP );
        serverMenu->addAction( serverOCSPAct );

        QAction *serverTSPAct = new QAction( tr( "TSP Server" ), this );
        bVal = isView( ACT_SERVER_TSP );
        serverTSPAct->setCheckable( true );
        serverTSPAct->setChecked( bVal );
        connect( serverTSPAct, &QAction::triggered, this, &MainWindow::viewServerTSP );
        serverMenu->addAction( serverTSPAct );

        QAction *serverCMPAct = new QAction( tr( "CMP Server" ), this );
        bVal = isView( ACT_SERVER_CMP );
        serverCMPAct->setCheckable( true );
        serverCMPAct->setChecked( bVal );
        connect( serverCMPAct, &QAction::triggered, this, &MainWindow::viewServerCMP );
        serverMenu->addAction( serverCMPAct );

        QAction *serverREGAct = new QAction( tr( "REG Server" ), this );
        bVal = isView( ACT_SERVER_REG );
        serverREGAct->setCheckable( true );
        serverREGAct->setChecked( bVal );
        connect( serverREGAct, &QAction::triggered, this, &MainWindow::viewServerREG );
        serverMenu->addAction( serverREGAct );

        QAction *serverCCAct = new QAction( tr( "CC Server" ), this );
        bVal = isView( ACT_SERVER_CC );
        serverCCAct->setCheckable( true );
        serverCCAct->setChecked( bVal );
        connect( serverCCAct, &QAction::triggered, this, &MainWindow::viewServerCC );
        serverMenu->addAction( serverCCAct );

        QAction *serverKMSAct = new QAction( tr( "KMS Server" ), this );
        bVal = isView( ACT_SERVER_KMS );
        serverKMSAct->setCheckable( true );
        serverKMSAct->setChecked( bVal );
        connect( serverKMSAct, &QAction::triggered, this, &MainWindow::viewServerKMS );
        serverMenu->addAction( serverKMSAct );

        QAction *helpServerStatusAct = new QAction( tr( "Server Status" ), this );
        bVal = isView( ACT_HELP_SERVER_STATUS );
        helpServerStatusAct->setCheckable( true );
        helpServerStatusAct->setChecked( bVal );
        connect( helpServerStatusAct, &QAction::triggered, this, &MainWindow::viewHelpServerStatus );
        helpMenu->addAction( helpServerStatusAct );
    }

    QAction *serviceTSPAct = new QAction( tr( "TSP Service" ), this );
    bVal = isView( ACT_SERVICE_TSP );
    serviceTSPAct->setCheckable( true );
    serviceTSPAct->setChecked( bVal );
    connect( serviceTSPAct, &QAction::triggered, this, &MainWindow::viewServiceTSP );
    serviceMenu->addAction( serviceTSPAct );

    QAction *serviceOCSPAct = new QAction( tr( "OCSP Service" ), this );
    bVal = isView( ACT_SERVICE_OCSP );
    serviceOCSPAct->setCheckable( true );
    serviceOCSPAct->setChecked( bVal );
    connect( serviceOCSPAct, &QAction::triggered, this, &MainWindow::viewServiceOCSP );
    serviceMenu->addAction( serviceOCSPAct );

    QAction *serviceCAAct = new QAction( tr( "CA Service" ), this );
    bVal = isView( ACT_SERVICE_CA );
    serviceCAAct->setCheckable( true );
    serviceCAAct->setChecked( bVal );
    connect( serviceCAAct, &QAction::triggered, this, &MainWindow::viewServiceCA );
    serviceMenu->addAction( serviceCAAct );

    QAction *serviceACMEAct = new QAction( tr( "ACME Service" ), this );
    bVal = isView( ACT_SERVICE_ACME );
    serviceACMEAct->setCheckable( true );
    serviceACMEAct->setChecked( bVal );
    connect( serviceACMEAct, &QAction::triggered, this, &MainWindow::viewServiceACME );
    serviceMenu->addAction( serviceACMEAct );

    QAction *helpSettingAct = new QAction( tr( "Settings" ), this );
    bVal = isView( ACT_HELP_SETTING );
    helpSettingAct->setCheckable( true );
    helpSettingAct->setChecked( bVal );
    connect( helpSettingAct, &QAction::triggered, this, &MainWindow::viewHelpSetting );
    helpMenu->addAction( helpSettingAct );

    QAction *helpClearLogAct = new QAction( tr( "Clear Log" ), this );
    bVal = isView( ACT_HELP_CLEAR_LOG );
    helpClearLogAct->setCheckable( true );
    helpClearLogAct->setChecked( bVal );
    connect( helpClearLogAct, &QAction::triggered, this, &MainWindow::viewHelpClearLog );
    helpMenu->addAction( helpClearLogAct );

    QAction *helpHaltLogAct = new QAction( tr( "Halt Log" ), this );
    bVal = isView( ACT_HELP_HALT_LOG );
    helpHaltLogAct->setCheckable( true );
    helpHaltLogAct->setChecked( bVal );
    connect( helpHaltLogAct, &QAction::triggered, this, &MainWindow::viewHelpHaltLog );
    helpMenu->addAction( helpHaltLogAct );

    QAction *helpAboutAct = new QAction( tr( "About CertStudio" ), this );
    bVal = isView( ACT_HELP_ABOUT );
    helpAboutAct->setCheckable( true );
    helpAboutAct->setChecked( bVal );
    connect( helpAboutAct, &QAction::triggered, this, &MainWindow::viewHelpAbout );
    helpMenu->addAction( helpAboutAct );

    viewMenu->addSeparator();
    QAction *setDefaultAct = new QAction( tr( "Set Default" ), this );
    connect( setDefaultAct, &QAction::triggered, this, &MainWindow::viewSetDefault );
    viewMenu->addAction( setDefaultAct );
}

void MainWindow::viewFileNew( bool bChecked )
{
    int nAct = ACT_FILE_NEW;

    if( new_act_ == nullptr ) return;

    if( bChecked == true )
    {
        file_tool_->insertAction( open_act_, new_act_ );
        setView( nAct );
    }
    else
    {
        file_tool_->removeAction( new_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewFileOpen( bool bChecked )
{
    int nAct = ACT_FILE_OPEN;

    if( open_act_ == nullptr ) return;

    if( bChecked == true )
    {
        file_tool_->insertAction( remote_db_act_, open_act_ );
        setView( nAct );
    }
    else
    {
        file_tool_->removeAction( open_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewFileRemoteDB( bool bChecked )
{
    int nAct = ACT_FILE_REMOTE_DB;

    if( remote_db_act_ == nullptr ) return;

    if( bChecked == true )
    {
        file_tool_->insertAction( logout_act_, remote_db_act_ );
        setView( nAct );
    }
    else
    {
        file_tool_->removeAction( remote_db_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewFileLogout( bool bChecked )
{
    int nAct = ACT_FILE_LOGOUT;

    if( logout_act_ == nullptr ) return;

    if( bChecked == true )
    {
        file_tool_->insertAction( quit_act_, logout_act_ );
        setView( nAct );
    }
    else
    {
        file_tool_->removeAction( logout_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewFileQuit( bool bChecked )
{
    int nAct = ACT_FILE_QUIT;

    if( quit_act_ == nullptr ) return;

    if( bChecked == true )
    {
        file_tool_->addAction( quit_act_ );
        setView( nAct );
    }
    else
    {
        file_tool_->removeAction( quit_act_ );
        unsetView( nAct );
    }
}


void MainWindow::viewToolNewKey( bool bChecked )
{
    int nAct = ACT_TOOL_NEW_KEY;

    if( new_key_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( make_req_act_, new_key_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( new_key_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolMakeReq( bool bChecked )
{
    int nAct = ACT_TOOL_MAKE_REQ;

    if( make_req_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( make_req_act_, make_req_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( make_req_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolMakeConfig( bool bChecked )
{
    int nAct = ACT_TOOL_MAKE_CONFIG;

    if( make_config_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( reg_user_act_, make_req_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( make_config_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolRegUser( bool bChecked )
{
    int nAct = ACT_TOOL_REG_USER;

    if( reg_user_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( reg_signer_act_, reg_user_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( reg_user_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolRegSigner( bool bChecked )
{
    int nAct = ACT_TOOL_REG_SIGNER;

    if( reg_signer_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( make_cert_profile_act_, reg_signer_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( reg_signer_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolMakeCertProfile( bool bChecked )
{
    int nAct = ACT_TOOL_MAKE_CERT_PROFILE;

    if( make_cert_profile_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( make_crl_profile_act_, make_cert_profile_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( make_cert_profile_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolMakeCRLProfile( bool bChecked )
{
    int nAct = ACT_TOOL_MAKE_CRL_PROFILE;

    if( make_crl_profile_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( make_cert_act_, make_crl_profile_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( make_crl_profile_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolMakeCert( bool bChecked )
{
    int nAct = ACT_TOOL_MAKE_CERT;

    if( make_cert_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( make_crl_act_, make_cert_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( make_cert_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolMakeCRL( bool bChecked )
{
    int nAct = ACT_TOOL_MAKE_CRL;

    if( make_crl_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( revoke_cert_act_, make_crl_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( make_crl_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolRevokeCert( bool bChecked )
{
    int nAct = ACT_TOOL_REVOKE_CERT;

    if( revoke_cert_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( ca_man_act_, revoke_cert_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( revoke_cert_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolCAMan( bool bChecked )
{
    int nAct = ACT_TOOL_CA_MAN;

    if( ca_man_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->insertAction( profile_man_act_, ca_man_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( ca_man_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewToolProfileMan( bool bChecked )
{
    int nAct = ACT_TOOL_PROFILE_MAN;

    if( profile_man_act_ == nullptr ) return;

    if( bChecked == true )
    {
        tool_tool_->addAction( profile_man_act_ );
        setView( nAct );
    }
    else
    {
        tool_tool_->removeAction( profile_man_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewDataImportData( bool bChecked )
{
    int nAct = ACT_DATA_IMPORT_DATA;

    if( import_data_act_ == nullptr ) return;

    if( bChecked == true )
    {
        data_tool_->insertAction( get_uri_act_, import_data_act_ );
        setView( nAct );
    }
    else
    {
        data_tool_->removeAction( import_data_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewDataGetURI( bool bChecked )
{
    int nAct = ACT_DATA_GET_URI;

    if( get_uri_act_ == nullptr ) return;

    if( bChecked == true )
    {
        data_tool_->insertAction( publish_ldap_act_, get_uri_act_ );
        setView( nAct );
    }
    else
    {
        data_tool_->removeAction( get_uri_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewDataPublishLDAP( bool bChecked )
{
    int nAct = ACT_DATA_PUBLISH_LDAP;

    if( publish_ldap_act_ == nullptr ) return;

    if( bChecked == true )
    {
        data_tool_->insertAction( set_passwd_act_, publish_ldap_act_ );
        setView( nAct );
    }
    else
    {
        data_tool_->removeAction( publish_ldap_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewDataSetPasswd( bool bChecked )
{
    int nAct = ACT_DATA_SET_PASSWD;

    if( set_passwd_act_ == nullptr ) return;

    if( bChecked == true )
    {
        data_tool_->insertAction( change_passwd_act_, set_passwd_act_ );
        setView( nAct );
    }
    else
    {
        data_tool_->removeAction( set_passwd_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewDataChangePasswd( bool bChecked )
{
    int nAct = ACT_DATA_CHANGE_PASSWD;

    if( change_passwd_act_ == nullptr ) return;

    if( bChecked == true )
    {
        data_tool_->insertAction( tsp_client_act_, change_passwd_act_ );
        setView( nAct );
    }
    else
    {
        data_tool_->removeAction( change_passwd_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewDataTSPClient( bool bChecked )
{
    int nAct = ACT_DATA_TSP_CLIENT;

    if( tsp_client_act_ == nullptr ) return;

    if( bChecked == true )
    {
        data_tool_->addAction( tsp_client_act_ );
        setView( nAct );
    }
    else
    {
        data_tool_->removeAction( tsp_client_act_ );
        unsetView( nAct );
    }
}


void MainWindow::viewServerOCSP( bool bChecked )
{
    int nAct = ACT_SERVER_OCSP;

    if( ocsp_act_ == nullptr ) return;

    if( bChecked == true )
    {
        server_tool_->insertAction( tsp_act_, ocsp_act_ );
        setView( nAct );
    }
    else
    {
        server_tool_->removeAction( ocsp_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewServerTSP( bool bChecked )
{
    int nAct = ACT_SERVER_TSP;

    if( tsp_act_ == nullptr ) return;

    if( bChecked == true )
    {
        server_tool_->insertAction( cmp_act_, tsp_act_ );
        setView( nAct );
    }
    else
    {
        server_tool_->removeAction( tsp_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewServerCMP( bool bChecked )
{
    int nAct = ACT_SERVER_CMP;

    if( cmp_act_ == nullptr ) return;

    if( bChecked == true )
    {
        server_tool_->insertAction( reg_act_, cmp_act_ );
        setView( nAct );
    }
    else
    {
        server_tool_->removeAction( cmp_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewServerREG( bool bChecked )
{
    int nAct = ACT_SERVER_REG;

    if( reg_act_ == nullptr ) return;

    if( bChecked == true )
    {
        server_tool_->insertAction( cc_act_, reg_act_ );
        setView( nAct );
    }
    else
    {
        server_tool_->removeAction( reg_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewServerCC( bool bChecked )
{
    int nAct = ACT_SERVER_CC;

    if( cc_act_ == nullptr ) return;

    if( bChecked == true )
    {
        server_tool_->insertAction( kms_act_, cc_act_ );
        setView( nAct );
    }
    else
    {
        server_tool_->removeAction( cc_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewServerKMS( bool bChecked )
{
    int nAct = ACT_SERVER_KMS;

    if( kms_act_ == nullptr ) return;

    if( bChecked == true )
    {
        server_tool_->insertAction( tsp_service_act_, kms_act_ );
        setView( nAct );
    }
    else
    {
        server_tool_->removeAction( kms_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewServiceTSP( bool bChecked )
{
    int nAct = ACT_SERVICE_TSP;

    if( tsp_service_act_ == nullptr ) return;

    if( bChecked == true )
    {
        service_tool_->insertAction( ocsp_service_act_, tsp_service_act_ );
        setView( nAct );
    }
    else
    {
        service_tool_->removeAction( tsp_service_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewServiceOCSP( bool bChecked )
{
    int nAct = ACT_SERVICE_OCSP;

    if( ocsp_service_act_ == nullptr ) return;

    if( bChecked == true )
    {
        service_tool_->insertAction( ca_service_act_, ocsp_service_act_ );
        setView( nAct );
    }
    else
    {
        service_tool_->removeAction( ocsp_service_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewServiceCA( bool bChecked )
{
    int nAct = ACT_SERVICE_CA;

    if( ca_service_act_ == nullptr ) return;

    if( bChecked == true )
    {
        service_tool_->insertAction( acme_service_act_, ca_service_act_ );
        setView( nAct );
    }
    else
    {
        service_tool_->removeAction( ca_service_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewServiceACME( bool bChecked )
{
    int nAct = ACT_SERVICE_ACME;

    if( acme_service_act_ == nullptr ) return;

    if( bChecked == true )
    {
        service_tool_->addAction( acme_service_act_ );
        setView( nAct );
    }
    else
    {
        service_tool_->removeAction( acme_service_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewHelpServerStatus( bool bChecked )
{
    int nAct = ACT_HELP_SERVER_STATUS;

    if( server_status_act_ == nullptr ) return;

    if( bChecked == true )
    {
        help_tool_->insertAction( setting_act_, server_status_act_ );
        setView( nAct );
    }
    else
    {
        help_tool_->removeAction( server_status_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewHelpSetting( bool bChecked )
{
    int nAct = ACT_HELP_SETTING;

    if( setting_act_ == nullptr ) return;

    if( bChecked == true )
    {
        help_tool_->insertAction( clear_log_act_, setting_act_ );
        setView( nAct );
    }
    else
    {
        help_tool_->removeAction( setting_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewHelpClearLog( bool bChecked )
{
    int nAct = ACT_HELP_CLEAR_LOG;

    if( clear_log_act_ == nullptr ) return;

    if( bChecked == true )
    {
        help_tool_->insertAction( halt_log_act_, clear_log_act_ );
        setView( nAct );
    }
    else
    {
        help_tool_->removeAction( clear_log_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewHelpHaltLog( bool bChecked )
{
    int nAct = ACT_HELP_HALT_LOG;

    if( halt_log_act_ == nullptr ) return;

    if( bChecked == true )
    {
        help_tool_->insertAction( about_act_, halt_log_act_ );
        setView( nAct );
    }
    else
    {
        help_tool_->removeAction( halt_log_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewHelpAbout( bool bChecked )
{
    int nAct = ACT_HELP_ABOUT;

    if( about_act_ == nullptr ) return;

    if( bChecked == true )
    {
        help_tool_->addAction( about_act_ );
        setView( nAct );
    }
    else
    {
        help_tool_->removeAction( about_act_ );
        unsetView( nAct );
    }
}

void MainWindow::viewSetDefault()
{
    bool bVal = manApplet->yesOrCancelBox( tr( "Would you like to change to the initial toolbar view?"), this, true );
    if( bVal == false ) return;

    manApplet->settingsMgr()->clearViewValue(VIEW_FILE);
    manApplet->settingsMgr()->clearViewValue(VIEW_TOOL);
    manApplet->settingsMgr()->clearViewValue(VIEW_DATA);
    manApplet->settingsMgr()->clearViewValue(VIEW_SERVER);
    manApplet->settingsMgr()->clearViewValue(VIEW_HELP);

    bVal = manApplet->yesOrNoBox(tr("Toolbar settings have changed. Restart now to apply them?"), this, false);
    if( bVal == false ) return;

    manApplet->restartApp();
}
