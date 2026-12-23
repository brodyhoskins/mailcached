package imapclient

import (
	"fmt"

	"github.com/brodyhoskins/mailcached/internal/goimap/internal/imapwire"
	"github.com/emersion/go-imap/v2"
)

// Store sends a STORE command.
//
// Unless StoreFlags.Silent is set, the server will return the updated values.
//
// A nil options pointer is equivalent to a zero options value.
func (c *Client) Store(numSet imap.NumSet, store *imap.StoreFlags, options *imap.StoreOptions) *FetchCommand {
	cmd := &FetchCommand{
		numSet: numSet,
		msgs:   make(chan *FetchMessageData, 128),
	}
	enc := c.beginCommand(uidCmdName("STORE", imapwire.NumSetKind(numSet)), cmd)
	enc.SP().NumSet(numSet).SP()
	if options != nil && options.UnchangedSince != 0 {
		enc.Special('(').Atom("UNCHANGEDSINCE").SP().ModSeq(options.UnchangedSince).Special(')').SP()
	}
	switch store.Op {
	case imap.StoreFlagsSet:
		// nothing to do
	case imap.StoreFlagsAdd:
		enc.Special('+')
	case imap.StoreFlagsDel:
		enc.Special('-')
	default:
		panic(fmt.Errorf("imapclient: unknown store flags op: %v", store.Op))
	}
	enc.Atom("FLAGS")
	if store.Silent {
		enc.Atom(".SILENT")
	}
	enc.SP().List(len(store.Flags), func(i int) {
		enc.Flag(store.Flags[i])
	})
	enc.end()
	return cmd
}

// StoreGmailLabels sends a STORE X-GM-LABELS, Gmail's X-GM-EXT-1
// extension. A label starting with "\" is a system label, such as
// "\Inbox"; any other is a mailbox name. Unless silent, the server
// returns the updated labels.
func (c *Client) StoreGmailLabels(numSet imap.NumSet, op imap.StoreFlagsOp, labels []string, silent bool) *FetchCommand {
	cmd := &FetchCommand{
		numSet: numSet,
		msgs:   make(chan *FetchMessageData, 128),
	}
	enc := c.beginCommand(uidCmdName("STORE", imapwire.NumSetKind(numSet)), cmd)
	enc.SP().NumSet(numSet).SP()
	switch op {
	case imap.StoreFlagsSet:
	case imap.StoreFlagsAdd:
		enc.Special('+')
	case imap.StoreFlagsDel:
		enc.Special('-')
	default:
		panic(fmt.Errorf("imapclient: unknown store flags op: %v", op))
	}
	enc.Atom("X-GM-LABELS")
	if silent {
		enc.Atom(".SILENT")
	}
	enc.SP().List(len(labels), func(i int) {
		if l := labels[i]; len(l) > 0 && l[0] == '\\' {
			enc.Flag(imap.Flag(l))
		} else {
			enc.Mailbox(l)
		}
	})
	enc.end()
	return cmd
}
