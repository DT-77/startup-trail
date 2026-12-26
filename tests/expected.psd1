# What should come out for each sample. Written before the first run.
# A line that says "Missed" is a known gap. If it is ever closed, the test fails here, and this list and the README need a new line.
@{
    Hidden = @{
        'Plain script in a variable'                     = 'Alarm, read'
        'Base64 in a variable'                           = 'Alarm, read'
        'The same, started by a scheduled task'          = 'Alarm, read'
        'Variable asked for as %boot%'                   = 'Alarm, read'
        'Variable asked for by the start of its name'    = 'Alarm, read'
        'Variable read straight from the registry'       = 'Alarm, read'
        'Words broken up with ` and +'                   = 'Alarm, read'
        'PowerShell -EncodedCommand, without a variable' = 'Look closer, read'
        'Base64 written backwards'                       = 'Alarm, read'
        'Script written backwards'                       = 'Alarm, read'
        'Packed with gzip, then base64'                  = 'Alarm, read'
        'Packed with deflate, then base64'               = 'Alarm, read'
        'XOR with a number in the command'               = 'Alarm, read'
        'Hex numbers'                                    = 'Alarm, read'
        'Letters written as numbers'                     = 'Alarm, read'
        'Junk letters inside the base64'                 = 'Alarm, read'
        'Base64 twice'                                   = 'Alarm, read'
        'Cut into three variables'                       = 'Alarm, read'
        'Cut into many numbered variables'               = 'Alarm, read'
        'Script in a variable that no command asks for'  = 'Alarm, read'
        'Script kept in another registry key'            = 'Alarm, not read'
        'Downloads its script at every start'            = 'Alarm, not read'
        'XOR with the number somewhere else'             = 'Look closer, not read'
        'Words put in order with -f'                     = 'Look closer, read'
        'A script file in a normal folder'               = 'Missed, not read'
        'A program file with a harmless name'            = 'Missed, not read'
    }
    Innocent = @{
        'OneDrive'                               = 'Normal'
        'Edge starting early'                    = 'Normal'
        'Windows Security icon'                  = 'Normal'
        'The normal desktop setting'             = 'Normal'
        'The normal sign-in setting'             = 'Normal'
        'Path and PSModulePath'                  = 'Normal'
        'A web address of a proxy'               = 'Normal'
        'A sign-in token'                        = 'Normal'
        'A key made of random letters'           = 'Normal'
        'A program that reads a normal variable' = 'Normal'
        'A task that runs a batch file'          = 'Normal'
        'A task that runs an office script'      = 'Look closer'
        'The Windows disk clean-up task'         = 'Normal'      # wrongly flagged once, on the first real PC
        'A maker''s support tool'                = 'Normal'
    }
}
