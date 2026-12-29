# ruff: noqa
# Made by osint_os.core.report_made. Do not edit.
MADE_FROM = '1f5e69110151abd2d72ebffa972c54adec490b94bfd00357b77ea35635a3df54 jinja2 3.1.6'
from jinja2.runtime import LoopContext, Macro, Markup, Namespace, TemplateNotFound, TemplateReference, TemplateRuntimeError, Undefined, escape, identity, internalcode, markup_join, missing, str_join
name = 'report.md.j2'

def root(context, missing=missing, environment=environment):
    resolve = context.resolve_or_missing
    undefined = environment.undefined
    concat = environment.concat
    cond_expr_undefined = Undefined
    if 0: yield None
    l_0_report = resolve('report')
    l_0_t = resolve('t')
    l_0_case = resolve('case')
    l_0_masked = resolve('masked')
    l_0_limits = resolve('limits')
    l_0_imported = resolve('imported')
    l_0_fill = resolve('fill')
    l_0_inputs = l_0_findings_table = missing
    try:
        t_1 = environment.filters['blocks']
    except KeyError:
        @internalcode
        def t_1(*unused):
            raise TemplateRuntimeError("No filter named 'blocks' found.")
    try:
        t_2 = environment.filters['details']
    except KeyError:
        @internalcode
        def t_2(*unused):
            raise TemplateRuntimeError("No filter named 'details' found.")
    try:
        t_3 = environment.filters['iso']
    except KeyError:
        @internalcode
        def t_3(*unused):
            raise TemplateRuntimeError("No filter named 'iso' found.")
    try:
        t_4 = environment.filters['join']
    except KeyError:
        @internalcode
        def t_4(*unused):
            raise TemplateRuntimeError("No filter named 'join' found.")
    try:
        t_5 = environment.filters['length']
    except KeyError:
        @internalcode
        def t_5(*unused):
            raise TemplateRuntimeError("No filter named 'length' found.")
    try:
        t_6 = environment.filters['map']
    except KeyError:
        @internalcode
        def t_6(*unused):
            raise TemplateRuntimeError("No filter named 'map' found.")
    try:
        t_7 = environment.filters['ours']
    except KeyError:
        @internalcode
        def t_7(*unused):
            raise TemplateRuntimeError("No filter named 'ours' found.")
    try:
        t_8 = environment.filters['prose']
    except KeyError:
        @internalcode
        def t_8(*unused):
            raise TemplateRuntimeError("No filter named 'prose' found.")
    try:
        t_9 = environment.filters['short']
    except KeyError:
        @internalcode
        def t_9(*unused):
            raise TemplateRuntimeError("No filter named 'short' found.")
    try:
        t_10 = environment.filters['size']
    except KeyError:
        @internalcode
        def t_10(*unused):
            raise TemplateRuntimeError("No filter named 'size' found.")
    try:
        t_11 = environment.filters['thing']
    except KeyError:
        @internalcode
        def t_11(*unused):
            raise TemplateRuntimeError("No filter named 'thing' found.")
    try:
        t_12 = environment.filters['when']
    except KeyError:
        @internalcode
        def t_12(*unused):
            raise TemplateRuntimeError("No filter named 'when' found.")
    pass
    def macro(l_1_items):
        t_13 = []
        l_1_max_inputs = resolve('max_inputs')
        if l_1_items is missing:
            l_1_items = undefined("parameter 'items' was not provided", name='items')
        pass
        t_13.append(
            str(environment.finalize(t_4(context.eval_ctx, l_1_items[:(undefined(name='max_inputs') if l_1_max_inputs is missing else l_1_max_inputs)], ', '))),
        )
        if (t_5(l_1_items) > (undefined(name='max_inputs') if l_1_max_inputs is missing else l_1_max_inputs)):
            pass
            t_13.extend((
                ' ',
                str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'more', n=(t_5(l_1_items) - (undefined(name='max_inputs') if l_1_max_inputs is missing else l_1_max_inputs))))),
            ))
        return concat(t_13)
    context.exported_vars.add('inputs')
    context.vars['inputs'] = l_0_inputs = Macro(environment, macro, 'inputs', ('items',), False, False, False, context.eval_ctx.autoescape)
    def macro(l_1_rows, l_1_open):
        t_14 = []
        if l_1_rows is missing:
            l_1_rows = undefined("parameter 'rows' was not provided", name='rows')
        if l_1_open is missing:
            l_1_open = undefined("parameter 'open' was not provided", name='open')
        pass
        t_14.extend((
            '| ',
            str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'finding'))),
            ' | ',
            str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'status'))),
            ' | ',
            str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'evidence'))),
            ' |\n|---|---|---|\n',
        ))
        for l_2_f in l_1_rows:
            l_2_cited = resolve('cited')
            _loop_vars = {}
            pass
            t_14.extend((
                '| ',
                str(environment.finalize(environment.getattr(l_2_f, 'text'))),
                ' | ',
            ))
            if l_1_open:
                pass
                t_14.extend((
                    str(environment.finalize((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'to_check') if (environment.getattr(l_2_f, 'severity') == 'check') else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'info')))),
                    ', ',
                ))
            t_14.extend((
                str(environment.finalize(environment.getattr(l_2_f, 'status_text'))),
                ' | ',
                str(environment.finalize(context.call((undefined(name='cited') if l_2_cited is missing else l_2_cited), environment.getattr(l_2_f, 'evidence'), _loop_vars=_loop_vars))),
                ' |\n',
            ))
        l_2_f = l_2_cited = missing
        return concat(t_14)
    context.exported_vars.add('findings_table')
    context.vars['findings_table'] = l_0_findings_table = Macro(environment, macro, 'findings_table', ('rows', 'open'), False, False, False, context.eval_ctx.autoescape)
    yield '# '
    yield str(environment.finalize(t_8(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'title'))))
    yield '\n\n'
    if environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'author'):
        pass
        yield '**'
        yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'author')))
        yield ':** '
        yield str(environment.finalize(t_8(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'author'))))
        yield '  \n'
    yield '**'
    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'date')))
    yield ':** '
    yield str(environment.finalize(t_7(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'date'))))
    yield '  \n**'
    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'case')))
    yield ':** '
    yield str(environment.finalize(t_8(environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'name'))))
    yield '\n\n'
    if environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'mask'):
        pass
        yield '> **'
        yield str(environment.finalize((undefined(name='masked') if l_0_masked is missing else l_0_masked)))
        yield '** '
        yield str(environment.finalize((undefined(name='limits') if l_0_limits is missing else l_0_limits)))
        yield '\n\n'
    yield '> '
    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'untrusted')))
    yield ' '
    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'zone')))
    yield '\n\n'
    if (undefined(name='imported') if l_0_imported is missing else l_0_imported):
        pass
        yield '> **'
        yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'imported')))
        yield '.** '
        yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'imported_note', date=t_3(environment.getattr((undefined(name='imported') if l_0_imported is missing else l_0_imported), 'at')))))
        if environment.getattr((undefined(name='imported') if l_0_imported is missing else l_0_imported), 'missing_evidence'):
            pass
            yield ' '
            yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'missing_evidence', n=environment.getattr((undefined(name='imported') if l_0_imported is missing else l_0_imported), 'missing_evidence'))))
        yield '\n\n'
    l_1_loop = missing
    for l_1_part, l_1_loop in LoopContext(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'sections'), undefined):
        l_1_confirmed = resolve('confirmed')
        l_1_opened = resolve('opened')
        l_1_gaps = resolve('gaps')
        l_1_unchecked = resolve('unchecked')
        l_1_ai_summary = resolve('ai_summary')
        l_1_zone = resolve('zone')
        l_1_notes = resolve('notes')
        l_1_changes = resolve('changes')
        l_1_counts = resolve('counts')
        l_1_watched = resolve('watched')
        l_1_evidence = resolve('evidence')
        l_1_bad_files = resolve('bad_files')
        l_1_files = resolve('files')
        l_1_method = resolve('method')
        l_1_scope = resolve('scope')
        l_1_generated = resolve('generated')
        l_1_audit = resolve('audit')
        _loop_vars = {}
        pass
        yield '## '
        yield str(environment.finalize(environment.getattr(l_1_loop, 'index')))
        yield '. '
        yield str(environment.finalize(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), l_1_part)))
        yield '\n\n'
        if (l_1_part == 'summary'):
            pass
            yield str(environment.finalize((t_8(context.call(environment.getattr(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'summary'), 'strip'), _loop_vars=_loop_vars)) if context.call(environment.getattr(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'summary'), 'strip'), _loop_vars=_loop_vars) else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_summary'))))
            yield '\n\n'
            if context.call(environment.getattr(environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'description'), 'strip'), _loop_vars=_loop_vars):
                pass
                yield '### '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'about_case')))
                yield '\n\n'
                if environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'description_by'):
                    pass
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'by_ai')))
                    yield ':\n\n'
                yield str(environment.finalize(t_8(context.call(environment.getattr(environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'description'), 'strip'), _loop_vars=_loop_vars))))
                yield '\n\n'
        elif (l_1_part == 'findings'):
            pass
            if (undefined(name='confirmed') if l_1_confirmed is missing else l_1_confirmed):
                pass
                yield '### '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'confirmed_part')))
                yield '\n\n'
                yield str(environment.finalize(t_7(context.call((undefined(name='findings_table') if l_0_findings_table is missing else l_0_findings_table), (undefined(name='confirmed') if l_1_confirmed is missing else l_1_confirmed), False, _loop_vars=_loop_vars))))
                yield '\n'
            elif (undefined(name='opened') if l_1_opened is missing else l_1_opened):
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'none_confirmed')))
                yield '\n\n'
            if (undefined(name='opened') if l_1_opened is missing else l_1_opened):
                pass
                yield '### '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'open_part')))
                yield '\n\n'
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'open_note')))
                yield '\n\n'
                yield str(environment.finalize(t_7(context.call((undefined(name='findings_table') if l_0_findings_table is missing else l_0_findings_table), (undefined(name='opened') if l_1_opened is missing else l_1_opened), True, _loop_vars=_loop_vars))))
                yield '\n'
            if ((not (undefined(name='confirmed') if l_1_confirmed is missing else l_1_confirmed)) and (not (undefined(name='opened') if l_1_opened is missing else l_1_opened))):
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_findings')))
                yield '\n\n'
        elif (l_1_part == 'unchecked'):
            pass
            if ((undefined(name='gaps') if l_1_gaps is missing else l_1_gaps) or (undefined(name='unchecked') if l_1_unchecked is missing else l_1_unchecked)):
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'unchecked_note')))
                yield '\n\n'
                for l_2_f in (undefined(name='gaps') if l_1_gaps is missing else l_1_gaps):
                    _loop_vars = {}
                    pass
                    yield '- '
                    yield str(environment.finalize(environment.getattr(l_2_f, 'text')))
                    if (environment.getattr(l_2_f, 'status') == 'rejected'):
                        pass
                        yield ' ('
                        yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'rejected')))
                        yield ')'
                    yield '\n'
                l_2_f = missing
                if (undefined(name='gaps') if l_1_gaps is missing else l_1_gaps):
                    pass
                    yield '\n'
                if (undefined(name='unchecked') if l_1_unchecked is missing else l_1_unchecked):
                    pass
                    yield '| '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'check_name')))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'reason')))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'inputs')))
                    yield ' |\n|---|---|---|\n'
                    for l_2_u in (undefined(name='unchecked') if l_1_unchecked is missing else l_1_unchecked):
                        l_2_title = resolve('title')
                        l_2_why = resolve('why')
                        _loop_vars = {}
                        pass
                        yield '| '
                        yield str(environment.finalize((context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_u, 'module'), _loop_vars=_loop_vars) if environment.getattr(l_2_u, 'module') else '')))
                        yield ' | '
                        yield str(environment.finalize(context.call((undefined(name='why') if l_2_why is missing else l_2_why), l_2_u, _loop_vars=_loop_vars)))
                        if environment.getattr(l_2_u, 'message'):
                            pass
                            yield ' '
                            yield str(environment.finalize(t_9(environment.getattr(l_2_u, 'message'))))
                        if environment.getattr(l_2_u, 'left_out'):
                            pass
                            yield ' ('
                            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'rejected')))
                            yield ')'
                        yield ' | '
                        yield str(environment.finalize(t_7(context.call((undefined(name='inputs') if l_0_inputs is missing else l_0_inputs), environment.getattr(l_2_u, 'inputs'), _loop_vars=_loop_vars))))
                        yield ' |\n'
                    l_2_u = l_2_title = l_2_why = missing
                    yield '\n'
            else:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_unchecked')))
                yield '\n\n'
        elif (l_1_part == 'notes'):
            pass
            if (undefined(name='ai_summary') if l_1_ai_summary is missing else l_1_ai_summary):
                pass
                yield '### '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'ai_summary')))
                yield '\n\n'
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'ai_summary_note')))
                yield '\n\n**'
                yield str(environment.finalize(t_12(environment.getattr((undefined(name='ai_summary') if l_1_ai_summary is missing else l_1_ai_summary), 'ts'))))
                yield ' '
                yield str(environment.finalize((undefined(name='zone') if l_1_zone is missing else l_1_zone)))
                yield '** · '
                yield str(environment.finalize(environment.getattr((undefined(name='ai_summary') if l_1_ai_summary is missing else l_1_ai_summary), 'program')))
                if context.call(environment.getattr(environment.getattr((undefined(name='ai_summary') if l_1_ai_summary is missing else l_1_ai_summary), 'actor'), 'startswith'), 'imported:', _loop_vars=_loop_vars):
                    pass
                    yield ' · '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'sent')))
                yield '\n\n'
                yield str(environment.finalize(t_1(environment.getattr((undefined(name='ai_summary') if l_1_ai_summary is missing else l_1_ai_summary), 'text'))))
                yield '\n\n'
                if environment.getattr((undefined(name='ai_summary') if l_1_ai_summary is missing else l_1_ai_summary), 'sources'):
                    pass
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'sources')))
                    yield ':\n\n'
                    for l_2_s in environment.getattr((undefined(name='ai_summary') if l_1_ai_summary is missing else l_1_ai_summary), 'sources'):
                        _loop_vars = {}
                        pass
                        yield '- '
                        yield str(environment.finalize(l_2_s))
                        yield '\n'
                    l_2_s = missing
                    yield '\n'
                if (undefined(name='notes') if l_1_notes is missing else l_1_notes):
                    pass
                    yield '### '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'notes')))
                    yield '\n\n'
            t_15 = 1
            for l_2_n in (undefined(name='notes') if l_1_notes is missing else l_1_notes):
                _loop_vars = {}
                pass
                yield '**'
                yield str(environment.finalize(t_12(environment.getattr(l_2_n, 'ts'))))
                yield ' '
                yield str(environment.finalize((undefined(name='zone') if l_1_zone is missing else l_1_zone)))
                yield '** · '
                yield str(environment.finalize(t_11(environment.getattr(l_2_n, 'entity_id'))))
                if context.call(environment.getattr(environment.getattr(l_2_n, 'actor'), 'startswith'), 'imported:', _loop_vars=_loop_vars):
                    pass
                    yield ' · '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'from_sender')))
                if environment.getattr(l_2_n, 'by_ai'):
                    pass
                    yield ' · '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'by_ai')))
                    if environment.getattr(l_2_n, 'said'):
                        pass
                        yield ': '
                        yield str(environment.finalize(environment.getattr(l_2_n, 'said')))
                yield '\n\n'
                yield str(environment.finalize(t_8(environment.getattr(l_2_n, 'text'))))
                yield '\n\n'
                t_15 = 0
            l_2_n = missing
            if t_15:
                pass
                if (not (undefined(name='ai_summary') if l_1_ai_summary is missing else l_1_ai_summary)):
                    pass
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_notes')))
                    yield '\n\n'
        elif (l_1_part == 'changes'):
            pass
            if (undefined(name='changes') if l_1_changes is missing else l_1_changes):
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'changes_note')))
                if (environment.getattr((undefined(name='counts') if l_1_counts is missing else l_1_counts), 'changes') > t_5((undefined(name='changes') if l_1_changes is missing else l_1_changes))):
                    pass
                    yield ' '
                    yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'changes_cut', n=t_5((undefined(name='changes') if l_1_changes is missing else l_1_changes)), all=environment.getattr((undefined(name='counts') if l_1_counts is missing else l_1_counts), 'changes'), _loop_vars=_loop_vars)))
                yield '\n\n| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'time')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'about')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'change')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'check_name')))
                yield ' |\n|---|---|---|---|\n'
                for l_2_c in (undefined(name='changes') if l_1_changes is missing else l_1_changes):
                    l_2_role_text = resolve('role_text')
                    l_2_title = resolve('title')
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(t_12(environment.getattr(l_2_c, 'ts'))))
                    yield ' | '
                    yield str(environment.finalize(t_11(environment.getattr(l_2_c, 'entity_id'))))
                    yield ' | '
                    if (environment.getattr(l_2_c, 'kind') == 'changed'):
                        pass
                        yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'changed')))
                        yield ': '
                        yield str(environment.finalize((t_11(environment.getattr(l_2_c, 'subject')) if (environment.getattr(l_2_c, 'subject') != environment.getattr(l_2_c, 'entity_id')) else '')))
                        yield ' '
                        yield str(environment.finalize(environment.getattr(l_2_c, 'attr')))
                        yield ': '
                        yield str(environment.finalize(t_9(environment.getattr(l_2_c, 'old'))))
                        yield ' → '
                        yield str(environment.finalize(t_9(environment.getattr(l_2_c, 'new'))))
                    else:
                        pass
                        yield str(environment.finalize(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), environment.getattr(l_2_c, 'kind'))))
                        yield ': '
                        yield str(environment.finalize(t_11(environment.getattr(l_2_c, 'subject'))))
                        if environment.getattr(l_2_c, 'role_detail'):
                            pass
                            yield ' ('
                            yield str(environment.finalize(context.call((undefined(name='role_text') if l_2_role_text is missing else l_2_role_text), environment.getattr(l_2_c, 'role_detail'), _loop_vars=_loop_vars)))
                            yield ')'
                    yield ' | '
                    yield str(environment.finalize(context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_c, 'module'), _loop_vars=_loop_vars)))
                    yield ' |\n'
                l_2_c = l_2_role_text = l_2_title = missing
                yield '\n'
            else:
                pass
                yield str(environment.finalize((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_changes') if (undefined(name='watched') if l_1_watched is missing else l_1_watched) else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'not_watched'))))
                yield '\n\n'
        elif (l_1_part == 'evidence'):
            pass
            if (undefined(name='evidence') if l_1_evidence is missing else l_1_evidence):
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'evidence_note')))
                yield '\n\n'
                if (undefined(name='bad_files') if l_1_bad_files is missing else l_1_bad_files):
                    pass
                    yield '**'
                    yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'evidence_bad', n=(undefined(name='bad_files') if l_1_bad_files is missing else l_1_bad_files), _loop_vars=_loop_vars)))
                    yield '**\n\n'
                yield '| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'number')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'file')))
                yield ' | SHA-256 | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'size')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'retrieved')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'source')))
                yield ' |\n|---|---|---|---|---|---|\n'
                for l_2_ev in (undefined(name='evidence') if l_1_evidence is missing else l_1_evidence):
                    l_2_about = resolve('about')
                    l_2_max_items = resolve('max_items')
                    l_2_title = resolve('title')
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(t_7(environment.getattr(l_2_ev, 'number'))))
                    yield ' | '
                    yield str(environment.finalize(t_4(context.eval_ctx, t_6(context, context.call((undefined(name='about') if l_2_about is missing else l_2_about), environment.getattr(l_2_ev, 'entity_ids'), _loop_vars=_loop_vars)[:(undefined(name='max_items') if l_2_max_items is missing else l_2_max_items)], 'thing'), ', ')))
                    if (t_5(context.call((undefined(name='about') if l_2_about is missing else l_2_about), environment.getattr(l_2_ev, 'entity_ids'), _loop_vars=_loop_vars)) > (undefined(name='max_items') if l_2_max_items is missing else l_2_max_items)):
                        pass
                        yield ' '
                        yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'more', n=(t_5(context.call((undefined(name='about') if l_2_about is missing else l_2_about), environment.getattr(l_2_ev, 'entity_ids'), _loop_vars=_loop_vars)) - (undefined(name='max_items') if l_2_max_items is missing else l_2_max_items)), _loop_vars=_loop_vars)))
                    yield ' '
                    yield str(environment.finalize(environment.getattr(l_2_ev, 'content_type')))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_ev, 'sha256')))
                    if (environment.getattr(l_2_ev, 'state') != 'ok'):
                        pass
                        yield ' **'
                        yield str(environment.finalize(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), str_join(('file_', environment.getattr(l_2_ev, 'state'), )))))
                        yield '**'
                    yield ' | '
                    yield str(environment.finalize(t_10(environment.getattr(l_2_ev, 'size'))))
                    yield ' | '
                    yield str(environment.finalize(t_12(environment.getattr(l_2_ev, 'retrieved_at'))))
                    yield ' | '
                    yield str(environment.finalize(context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_ev, 'module'), _loop_vars=_loop_vars)))
                    yield ' '
                    yield str(environment.finalize(environment.getattr(l_2_ev, 'url')))
                    yield ' |\n'
                l_2_ev = l_2_about = l_2_max_items = l_2_title = missing
                yield '\n'
            else:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_evidence')))
                yield '\n\n'
            if (undefined(name='files') if l_1_files is missing else l_1_files):
                pass
                yield '### '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'files')))
                yield '\n\n| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'file')))
                yield ' | SHA-256 | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'size')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'first_seen')))
                yield ' |\n|---|---|---|---|\n'
                for l_2_f in (undefined(name='files') if l_1_files is missing else l_1_files):
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(environment.getattr(l_2_f, 'name')))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_f, 'sha256')))
                    yield ' | '
                    yield str(environment.finalize((t_10(environment.getattr(l_2_f, 'size')) if environment.getattr(l_2_f, 'size') else '')))
                    yield ' | '
                    yield str(environment.finalize(t_12(environment.getattr(l_2_f, 'first_seen'))))
                    yield ' |\n'
                l_2_f = missing
                yield '\n'
        elif (l_1_part == 'method'):
            pass
            yield '- **'
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'runs')))
            yield ':** '
            yield str(environment.finalize(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'runs')))
            yield '\n'
            if environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'first'):
                pass
                yield '- **'
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'period')))
                yield ':** '
                yield str(environment.finalize(t_12(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'first'))))
                yield ' – '
                yield str(environment.finalize(t_12(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'last'))))
                yield '\n- **'
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'network')))
                yield ':** '
                l_2_loop = missing
                for (l_2_k, l_2_n), l_2_loop in LoopContext(context.call(environment.getattr(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'network'), 'items'), _loop_vars=_loop_vars), undefined):
                    _loop_vars = {}
                    pass
                    if (not environment.getattr(l_2_loop, 'first')):
                        pass
                        yield ', '
                    yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), str_join(('net_', l_2_k, )), n=l_2_n, _loop_vars=_loop_vars)))
                l_2_loop = l_2_k = l_2_n = missing
                yield '\n'
            yield '- **'
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'scope')))
            yield ':** '
            yield str(environment.finalize((t_4(context.eval_ctx, (undefined(name='scope') if l_1_scope is missing else l_1_scope), ', ') if (undefined(name='scope') if l_1_scope is missing else l_1_scope) else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_scope'))))
            yield '\n- **'
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'llm')))
            yield ':** '
            yield str(environment.finalize((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'llm_yes') if environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'allow_external_llm') else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'llm_no'))))
            yield '\n- **'
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'engine')))
            yield ':** '
            yield str(environment.finalize(environment.getattr((undefined(name='generated') if l_1_generated is missing else l_1_generated), 'engine')))
            yield '\n- **'
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'audit')))
            yield ':** '
            if environment.getattr((undefined(name='audit') if l_1_audit is missing else l_1_audit), 'ok'):
                pass
                yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'audit_ok', n=environment.getattr((undefined(name='audit') if l_1_audit is missing else l_1_audit), 'entries'), _loop_vars=_loop_vars)))
            else:
                pass
                yield '**'
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'audit_bad')))
                yield '** '
                yield str(environment.finalize(environment.getattr((undefined(name='audit') if l_1_audit is missing else l_1_audit), 'message')))
            yield '\n\n'
            if environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'modules'):
                pass
                yield '| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'check_name')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'level')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'times')))
                yield ' |\n|---|---|---|\n'
                for l_2_m in environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'modules'):
                    l_2_title = resolve('title')
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_m, 'module'), _loop_vars=_loop_vars)))
                    yield ' '
                    yield str(environment.finalize(environment.getattr(l_2_m, 'module')))
                    yield ' | '
                    yield str(environment.finalize(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), str_join(('level_', environment.getattr(l_2_m, 'level'), )))))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_m, 'runs')))
                    yield ' |\n'
                l_2_m = l_2_title = missing
                yield '\n'
            else:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_modules')))
                yield '\n\n'
    l_1_loop = l_1_part = l_1_confirmed = l_1_opened = l_1_gaps = l_1_unchecked = l_1_ai_summary = l_1_zone = l_1_notes = l_1_changes = l_1_counts = l_1_watched = l_1_evidence = l_1_bad_files = l_1_files = l_1_method = l_1_scope = l_1_generated = l_1_audit = missing
    for l_1_part in environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'appendix'):
        l_1_entities_by_type = resolve('entities_by_type')
        l_1_relations = resolve('relations')
        l_1_sure_notes = resolve('sure_notes')
        l_1_timeline = resolve('timeline')
        _loop_vars = {}
        pass
        yield '## '
        yield str(environment.finalize(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), l_1_part)))
        yield '\n\n'
        if (l_1_part == 'values'):
            pass
            t_16 = 1
            for (l_2_type, l_2_items) in context.call(environment.getattr((undefined(name='entities_by_type') if l_1_entities_by_type is missing else l_1_entities_by_type), 'items'), _loop_vars=_loop_vars):
                l_2_type_name = resolve('type_name')
                _loop_vars = {}
                pass
                yield '### '
                yield str(environment.finalize(context.call((undefined(name='type_name') if l_2_type_name is missing else l_2_type_name), l_2_type, _loop_vars=_loop_vars)))
                yield ' ('
                yield str(environment.finalize(t_5(l_2_items)))
                yield ')\n\n| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'value')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'trust')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'sources')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'last_seen')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'attributes')))
                yield ' |\n|---|---|---|---|---|\n'
                for l_3_e in l_2_items:
                    l_3_gone = resolve('gone')
                    l_3_gone_text = resolve('gone_text')
                    l_3_facts = resolve('facts')
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(environment.getattr(l_3_e, 'value')))
                    if (environment.getattr(l_3_e, 'id') in (undefined(name='gone') if l_3_gone is missing else l_3_gone)):
                        pass
                        yield ' ('
                        yield str(environment.finalize(context.call((undefined(name='gone_text') if l_3_gone_text is missing else l_3_gone_text), environment.getattr(l_3_e, 'id'), _loop_vars=_loop_vars)))
                        yield ')'
                    yield ' | '
                    yield str(environment.finalize((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'analyst') if (environment.getattr(l_3_e, 'trust') == 'analyst') else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'untrusted_by'))))
                    yield ' | '
                    yield str(environment.finalize(t_4(context.eval_ctx, environment.getattr(l_3_e, 'sources'), ', ')))
                    yield ' | '
                    yield str(environment.finalize(t_3(environment.getattr(l_3_e, 'last_seen'))))
                    yield ' | '
                    for (l_4_k, l_4_v) in context.call((undefined(name='facts') if l_3_facts is missing else l_3_facts), environment.getattr(l_3_e, 'attrs'), _loop_vars=_loop_vars):
                        _loop_vars = {}
                        pass
                        if l_4_k:
                            pass
                            yield str(environment.finalize(str_join((l_4_k, ': ', l_4_v, ))))
                            yield ' '
                        else:
                            pass
                            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'cut')))
                    l_4_k = l_4_v = missing
                    yield ' |\n'
                l_3_e = l_3_gone = l_3_gone_text = l_3_facts = missing
                yield '\n'
                t_16 = 0
            l_2_type = l_2_items = l_2_type_name = missing
            if t_16:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_entities')))
                yield '\n\n'
            yield '### '
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'relations')))
            yield '\n\n'
            if (undefined(name='relations') if l_1_relations is missing else l_1_relations):
                pass
                for l_2_note in (undefined(name='sure_notes') if l_1_sure_notes is missing else l_1_sure_notes):
                    _loop_vars = {}
                    pass
                    yield str(environment.finalize(l_2_note))
                    yield '\n\n'
                l_2_note = missing
                yield '| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'from')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'kind')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'to')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'source')))
                yield ' |\n|---|---|---|---|\n'
                for l_2_r in (undefined(name='relations') if l_1_relations is missing else l_1_relations):
                    l_2_role_of = resolve('role_of')
                    l_2_role_text = resolve('role_text')
                    l_2_sure = resolve('sure')
                    l_2_gone = resolve('gone')
                    l_2_gone_text = resolve('gone_text')
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(t_11(environment.getattr(l_2_r, 'src'))))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_r, 'kind')))
                    if context.call((undefined(name='role_of') if l_2_role_of is missing else l_2_role_of), environment.getattr(l_2_r, 'attrs'), _loop_vars=_loop_vars):
                        pass
                        yield ' ('
                        yield str(environment.finalize(context.call((undefined(name='role_text') if l_2_role_text is missing else l_2_role_text), context.call((undefined(name='role_of') if l_2_role_of is missing else l_2_role_of), environment.getattr(l_2_r, 'attrs'), _loop_vars=_loop_vars), _loop_vars=_loop_vars)))
                        yield ')'
                    if context.call((undefined(name='sure') if l_2_sure is missing else l_2_sure), l_2_r, _loop_vars=_loop_vars):
                        pass
                        yield ', '
                        yield str(environment.finalize(context.call((undefined(name='sure') if l_2_sure is missing else l_2_sure), l_2_r, _loop_vars=_loop_vars)))
                    yield ' | '
                    yield str(environment.finalize(t_11(environment.getattr(l_2_r, 'dst'))))
                    if (environment.getattr(l_2_r, 'id') in (undefined(name='gone') if l_2_gone is missing else l_2_gone)):
                        pass
                        yield ' ('
                        yield str(environment.finalize(context.call((undefined(name='gone_text') if l_2_gone_text is missing else l_2_gone_text), environment.getattr(l_2_r, 'id'), _loop_vars=_loop_vars)))
                        yield ')'
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_r, 'source')))
                    yield ' |\n'
                l_2_r = l_2_role_of = l_2_role_text = l_2_sure = l_2_gone = l_2_gone_text = missing
                yield '\n'
            else:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_relations')))
                yield '\n\n'
        else:
            pass
            if (undefined(name='timeline') if l_1_timeline is missing else l_1_timeline):
                pass
                yield '| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'time')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'event')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'details')))
                yield ' |\n|---|---|---|\n'
                for l_2_x in (undefined(name='timeline') if l_1_timeline is missing else l_1_timeline):
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(t_3(environment.getattr(l_2_x, 'ts'))))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_x, 'kind')))
                    yield ' | '
                    yield str(environment.finalize(t_2(l_2_x)))
                    yield ' |\n'
                l_2_x = missing
                yield '\n'
            else:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_timeline')))
                yield '\n\n'
    l_1_part = l_1_entities_by_type = l_1_relations = l_1_sure_notes = l_1_timeline = missing

blocks = {}
debug_info = '3=91&4=109&5=118&7=125&8=131&11=151&13=153&14=156&16=161&17=165&19=169&20=172&23=177&25=181&26=184&30=193&31=214&33=218&34=220&36=222&37=225&39=227&40=229&43=231&46=233&47=235&48=238&50=240&51=242&52=244&55=246&56=249&58=251&60=253&62=255&63=257&66=259&67=261&68=263&70=265&71=269&73=277&76=280&77=283&79=289&80=295&85=314&88=316&89=318&90=321&92=323&94=325&97=335&99=337&100=339&102=341&103=345&107=349&108=352&112=355&113=359&116=377&119=383&120=385&124=387&125=389&126=391&129=397&131=405&132=411&136=443&139=445&140=447&141=449&143=451&144=454&147=457&149=467&150=474&154=503&157=505&158=508&160=510&162=516&163=520&167=530&168=533&169=537&170=540&171=546&174=559&175=563&176=567&177=571&180=583&181=586&183=592&184=597&188=609&193=612&194=620&196=622&197=625&198=630&200=634&202=644&203=651&207=682&210=685&212=687&213=689&214=692&217=696&219=704&220=713&224=739&228=743&229=746&231=752&232=756&236=766'
