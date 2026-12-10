# system_info.pl
# Contribute a ModSecurity block to Webmin's System Information page.
#
# The rows already on that page -- Webmin version, Virtualmin version, Firewall
# version -- are hardcoded in the Authentic theme, so a module cannot add to
# that table. list_system_info() is the supported route: it renders as its own
# block on the same page and survives theme upgrades.
#
# Keep this cheap. The page is loaded often, so nothing here may tail the logs
# or reach the network: package query, a config read, and a rules-file read.

do 'modsec-lib.pl';    ## no critic

our (%text, %config, %access, $module_name);

# list_system_info(&data, &in)
# One "table" block: engine version and state, rule set, and this module.
sub list_system_info
{
my ($data, $in) = @_;
# Webmin loads this through foreign_require, and in that package $module_name
# comes back undefined -- which turned the access check into
# foreign_available(undef) and hid the block from everyone. Fall back to the
# literal name so the check tests what it is meant to test.
my $mod = $module_name || "virtualmin-modsec";
return ( ) if (!&foreign_available($mod));
# Respect the module's own view right when an ACL has set it.
return ( ) if (defined($access{'view'}) && !$access{'view'});

my @table;
my $unknown = $text{'sysinfo_unknown'} || "Unknown";

my $mv = &modsec_version();
push(@table, { 'desc'  => $text{'sysinfo_modsec'},
	       'value' => $mv ? &html_escape($mv) : $unknown });

my $eng = &get_engine_state();
push(@table, { 'desc'  => $text{'sysinfo_engine'},
	       'value' => $eng ? "<b>".&html_escape($eng)."</b>" : $unknown });

my $cv = &crs_version_installed();
push(@table, { 'desc'  => $text{'sysinfo_crs'},
	       'value' => $cv ? &html_escape($cv)
			      : ($text{'sysinfo_nocrs'} || $unknown) });

my $mod = &module_version();
push(@table, { 'desc'  => $text{'sysinfo_manager'},
	       'value' => $mod ? &html_escape($mod) : $unknown });

# Webmin sorts blocks by descending priority and everything without one
# lands at 0, which buried this block near the foot of the page. 100 is
# the core system table and Virtualmin's own top block; 50 sits below
# those and above the unprioritised crowd.
return ( { 'type'  => 'table',
	   'id'    => 'virtualmin-modsec',
	   'desc'  => $text{'sysinfo_title'},
	   'open'  => 1,
	   'priority' => 50,
	   'table' => \@table } );
}

1;
